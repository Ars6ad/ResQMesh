package org.resqmesh.app.storage

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface RelayFrameDao {

    @Query("SELECT * FROM relay_frames WHERE domainTag = :domainTag ORDER BY localReceivedAtMs DESC")
    fun observeByDomain(domainTag: Int): Flow<List<RelayFrameEntity>>

    @Query("SELECT EXISTS(SELECT 1 FROM relay_frames WHERE dedupHash = :dedupHash)")
    suspend fun exists(dedupHash: String): Boolean

    @Query("SELECT dedupHash FROM relay_frames WHERE domainTag = :domainTag AND dedupHash IN (:hashes)")
    suspend fun findExistingHashes(domainTag: Int, hashes: List<String>): List<String>

    @Query(
        """
        SELECT dedupHash FROM relay_frames
        WHERE domainTag = :domainTag AND hopLimit > 0
        ORDER BY
            CASE partition WHEN 'CONTROL' THEN 0 WHEN 'OWN' THEN 1 ELSE 2 END ASC,
            localReceivedAtMs DESC
        LIMIT :limit
        """,
    )
    suspend fun getSummaryHashes(domainTag: Int, limit: Int): List<String>

    @Query(
        """
        SELECT * FROM relay_frames
        WHERE domainTag = :domainTag AND dedupHash IN (:hashes) AND hopLimit > 0
        """,
    )
    suspend fun getForwardableByHashes(domainTag: Int, hashes: List<String>): List<RelayFrameEntity>

    @Query("SELECT * FROM relay_frames WHERE domainTag = :domainTag AND partition = :partition")
    suspend fun getByPartition(domainTag: Int, partition: String): List<RelayFrameEntity>

    @Query(
        """
        SELECT * FROM relay_frames
        WHERE domainTag = :domainTag AND frameType = :frameType
        ORDER BY localReceivedAtMs ASC
        LIMIT :limit
        """,
    )
    suspend fun getByDomainAndType(domainTag: Int, frameType: Int, limit: Int): List<RelayFrameEntity>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIgnore(entity: RelayFrameEntity): Long

    @Query("DELETE FROM relay_frames WHERE dedupHash IN (:hashes)")
    suspend fun deleteByHashes(hashes: List<String>): Int

    @Query(
        """
        UPDATE relay_frames
        SET timesForwarded = timesForwarded + 1,
            handedToPeer = CASE WHEN originatedHere = 1 THEN 1 ELSE handedToPeer END
        WHERE dedupHash = :dedupHash
        """,
    )
    suspend fun markReceiptReceived(dedupHash: String)

    @Query("DELETE FROM relay_frames")
    suspend fun clearAll()
}

@Dao
interface MetricEventDao {

    @Query("SELECT * FROM metric_events ORDER BY timestampMs ASC")
    suspend fun getAllAsc(): List<MetricEventEntity>

    @Query("SELECT * FROM metric_events ORDER BY timestampMs DESC LIMIT 200")
    fun observeRecent(): Flow<List<MetricEventEntity>>

    @Insert
    suspend fun insert(event: MetricEventEntity)

    @Query("DELETE FROM metric_events")
    suspend fun clearAll()
}

@Dao
interface VerifiedAlertDao {

    @Query("SELECT * FROM verified_alerts WHERE domainTag = :domainTag ORDER BY severityCode DESC, createdAtSec DESC")
    fun observeByDomain(domainTag: Int): Flow<List<VerifiedAlertEntity>>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIgnore(alert: VerifiedAlertEntity): Long

    @Query("DELETE FROM verified_alerts")
    suspend fun clearAll()
}

@Dao
interface OwnSosStatusDao {

    @Query("SELECT * FROM own_sos_status WHERE domainTag = :domainTag ORDER BY createdAtSec DESC, rowid DESC")
    fun observeByDomain(domainTag: Int): Flow<List<OwnSosStatusEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: OwnSosStatusEntity)

    @Query("UPDATE own_sos_status SET statusStep = 2 WHERE dedupHash = :dedupHash AND statusStep < 2")
    suspend fun markHandedToPeer(dedupHash: String)

    @Query(
        """
        UPDATE own_sos_status
        SET statusStep = :newStep, ackNote = :note
        WHERE domainTag = :domainTag AND ackTokenHex = :ackTokenHex AND statusStep < :newStep
        """,
    )
    suspend fun applySignedAck(domainTag: Int, ackTokenHex: String, newStep: Int, note: String): Int

    @Query("SELECT ackTokenHex FROM own_sos_status WHERE domainTag = :domainTag ORDER BY rowid DESC LIMIT 1")
    suspend fun latestAckToken(domainTag: Int): String?

    @Query("DELETE FROM own_sos_status")
    suspend fun clearAll()
}
