package org.resqmesh.app.storage

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [RelayFrameEntity::class, MetricEventEntity::class],
    version = 1,
    exportSchema = true,
)
abstract class ResQMeshDatabase : RoomDatabase() {
    abstract fun relayFrameDao(): RelayFrameDao
    abstract fun metricEventDao(): MetricEventDao

    companion object {
        fun build(context: Context): ResQMeshDatabase {
            return Room.databaseBuilder(
                context.applicationContext,
                ResQMeshDatabase::class.java,
                "resqmesh_phase2.db",
            ).build()
        }
    }
}
