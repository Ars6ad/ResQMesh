package org.resqmesh.app.storage

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface RelayFrameDao {

    @Query("SELECT * FROM relay_frames ORDER BY localReceivedAtMs DESC")
    fun observeAll(): Flow<List<RelayFrameEntity>>

    @Query("SELECT EXISTS(SELECT 1 FROM relay_frames WHERE dedupHash = :dedupHash)")
    suspend fun exists(dedupHash: String): Boolean

    @Query("SELECT * FROM relay_frames WHERE dedupHash = :dedupHash LIMIT 1")
    suspend fun getByHash(dedupHash: String): RelayFrameEntity?

    @Query("SELECT dedupHash FROM relay_frames WHERE dedupHash IN (:hashes)")
    suspend fun findExistingHashes(hashes: List<String>): List<String>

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
        WHERE dedupHash IN (:hashes) AND hopLimit > 0
        """,
    )
    suspend fun getForwardableByHashes(hashes: List<String>): List<RelayFrameEntity>

    @Query("SELECT * FROM relay_frames WHERE partition = :partition")
    suspend fun getByPartition(partition: String): List<RelayFrameEntity>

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

    @Query("SELECT COUNT(*) FROM metric_events WHERE eventType = :eventType")
    fun observeCountByType(eventType: String): Flow<Int>

    @Query("SELECT * FROM metric_events ORDER BY timestampMs DESC LIMIT 200")
    fun observeRecent(): Flow<List<MetricEventEntity>>

    @Insert
    suspend fun insert(event: MetricEventEntity)

    @Query("DELETE FROM metric_events")
    suspend fun clearAll()
}
