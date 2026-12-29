package org.resqmesh.app.protocol

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction

/**
 * Strict RFC 8949 §4.2.1 Core Deterministic CBOR encoder/decoder for ResQMesh payloads.
 * Supports: uint/nint (Long), bstr (ByteArray), tstr (String), array (List),
 * map (Map<Int, Any?> sorted by canonical key bytes), Boolean, null.
 * Rejects: floats, tags, indefinite lengths, non-shortest ints, duplicate/unsorted map keys,
 * invalid UTF-8, trailing bytes, excessive nesting.
 */
object CanonicalCbor {

    class CborException(message: String) : IllegalArgumentException(message)

    fun encode(value: Any?): ByteArray {
        val out = ByteArrayOutputStream()
        writeItem(out, value)
        return out.toByteArray()
    }

    private fun writeHead(out: ByteArrayOutputStream, major: Int, value: Long) {
        val prefix = major shl 5
        val u = value.toULong()
        when {
            u < 24UL -> out.write(prefix or u.toInt())
            u <= 0xFFUL -> {
                out.write(prefix or 24)
                out.write(u.toInt())
            }
            u <= 0xFFFFUL -> {
                out.write(prefix or 25)
                out.write(((u shr 8) and 0xFFUL).toInt())
                out.write((u and 0xFFUL).toInt())
            }
            u <= 0xFFFFFFFFUL -> {
                out.write(prefix or 26)
                val b = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(u.toInt()).array()
                out.write(b)
            }
            else -> {
                out.write(prefix or 27)
                val b = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array()
                out.write(b)
            }
        }
    }

    private fun writeItem(out: ByteArrayOutputStream, value: Any?) {
        when (value) {
            null -> out.write(0xF6)
            is Boolean -> out.write(if (value) 0xF5 else 0xF4)
            is Int -> writeItem(out, value.toLong())
            is Long -> {
                if (value >= 0L) {
                    writeHead(out, 0, value)
                } else {
                    writeHead(out, 1, -1L - value)
                }
            }
            is ByteArray -> {
                writeHead(out, 2, value.size.toLong())
                out.write(value)
            }
            is String -> {
                val utf8 = value.toByteArray(Charsets.UTF_8)
                writeHead(out, 3, utf8.size.toLong())
                out.write(utf8)
            }
            is List<*> -> {
                writeHead(out, 4, value.size.toLong())
                for (item in value) writeItem(out, item)
            }
            is Map<*, *> -> {
                val pairs = ArrayList<Pair<ByteArray, ByteArray>>(value.size)
                val seen = HashSet<Int>(value.size)
                for ((k, v) in value) {
                    val keyInt = k as? Int ?: throw CborException("Map keys must be Int")
                    if (!seen.add(keyInt)) throw CborException("Duplicate map key: $keyInt")
                    pairs.add(encode(keyInt) to encode(v))
                }
                pairs.sortWith { a, b -> compareCanonical(a.first, b.first) }
                writeHead(out, 5, pairs.size.toLong())
                for ((kb, vb) in pairs) {
                    out.write(kb)
                    out.write(vb)
                }
            }
            else -> throw CborException("Unsupported CBOR type: ${value::class.java.simpleName}")
        }
    }

    fun decodeStrict(data: ByteArray, maxDepth: Int = 4): Any? {
        val reader = Reader(data, maxDepth)
        val result = reader.readItem(0)
        if (reader.pos != data.size) throw CborException("Trailing bytes after CBOR item")
        return result
    }

    private fun compareCanonical(a: ByteArray, b: ByteArray): Int {
        if (a.size != b.size) return a.size - b.size
        for (i in a.indices) {
            val av = a[i].toInt() and 0xFF
            val bv = b[i].toInt() and 0xFF
            if (av != bv) return av - bv
        }
        return 0
    }

    private class Reader(
        private val data: ByteArray,
        private val maxDepth: Int,
    ) {
        var pos = 0

        private fun readBytes(count: Int): ByteArray {
            if (count < 0 || pos + count > data.size) throw CborException("Truncated CBOR")
            val chunk = data.copyOfRange(pos, pos + count)
            pos += count
            return chunk
        }

        private fun readArg(additional: Int): ULong {
            return when {
                additional < 24 -> additional.toULong()
                additional == 24 -> {
                    val v = readBytes(1)[0].toInt() and 0xFF
                    if (v < 24) throw CborException("Non-canonical uint8")
                    v.toULong()
                }
                additional == 25 -> {
                    val v = ByteBuffer.wrap(readBytes(2)).order(ByteOrder.BIG_ENDIAN).short.toInt() and 0xFFFF
                    if (v <= 0xFF) throw CborException("Non-canonical uint16")
                    v.toULong()
                }
                additional == 26 -> {
                    val v = ByteBuffer.wrap(readBytes(4)).order(ByteOrder.BIG_ENDIAN).int.toUInt()
                    if (v <= 0xFFFFU) throw CborException("Non-canonical uint32")
                    v.toULong()
                }
                additional == 27 -> {
                    val v = ByteBuffer.wrap(readBytes(8)).order(ByteOrder.BIG_ENDIAN).long.toULong()
                    if (v <= 0xFFFFFFFFUL) throw CborException("Non-canonical uint64")
                    v
                }
                else -> throw CborException("Indefinite or reserved length rejected")
            }
        }

        fun readItem(depth: Int): Any? {
            if (depth > maxDepth) throw CborException("Nesting depth exceeded")
            val init = readBytes(1)[0].toInt() and 0xFF
            val major = init ushr 5
            val add = init and 0x1F
            return when (major) {
                0 -> {
                    val u = readArg(add)
                    if (u > Long.MAX_VALUE.toULong()) throw CborException("uint exceeds signed int64")
                    u.toLong()
                }
                1 -> {
                    val u = readArg(add)
                    if (u > Long.MAX_VALUE.toULong()) throw CborException("nint exceeds signed int64")
                    -1L - u.toLong()
                }
                2 -> {
                    val len = readArg(add)
                    if (len > data.size.toULong()) throw CborException("bstr length overflow")
                    readBytes(len.toInt())
                }
                3 -> {
                    val len = readArg(add)
                    if (len > data.size.toULong()) throw CborException("tstr length overflow")
                    val raw = readBytes(len.toInt())
                    val decoder = Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                    try {
                        decoder.decode(ByteBuffer.wrap(raw)).toString()
                    } catch (_: Exception) {
                        throw CborException("Invalid UTF-8 in tstr")
                    }
                }
                4 -> {
                    val count = readArg(add)
                    if (count > 1024UL) throw CborException("Array too large")
                    List(count.toInt()) { readItem(depth + 1) }
                }
                5 -> {
                    val count = readArg(add)
                    if (count > 128UL) throw CborException("Map too large")
                    val map = LinkedHashMap<Int, Any?>(count.toInt())
                    var prevKeyBytes: ByteArray? = null
                    repeat(count.toInt()) {
                        val keyStart = pos
                        val keyObj = readItem(depth + 1)
                        val keyBytes = data.copyOfRange(keyStart, pos)
                        val keyLong = keyObj as? Long ?: throw CborException("Map keys must be integers")
                        if (keyLong < Int.MIN_VALUE || keyLong > Int.MAX_VALUE) {
                            throw CborException("Map key out of Int range")
                        }
                        if (prevKeyBytes != null) {
                            val cmp = compareCanonical(keyBytes, prevKeyBytes!!)
                            if (cmp == 0) throw CborException("Duplicate CBOR map key")
                            if (cmp < 0) throw CborException("Unsorted CBOR map keys")
                        }
                        prevKeyBytes = keyBytes
                        map[keyLong.toInt()] = readItem(depth + 1)
                    }
                    map
                }
                7 -> when (add) {
                    20 -> false
                    21 -> true
                    22 -> null
                    else -> throw CborException("Floats or reserved simple values rejected")
                }
                else -> throw CborException("CBOR tags rejected")
            }
        }
    }
}
