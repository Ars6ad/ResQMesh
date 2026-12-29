package org.resqmesh.app.storage

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        RelayFrameEntity::class,
        MetricEventEntity::class,
        VerifiedAlertEntity::class,
        OwnSosStatusEntity::class,
    ],
    version = 2,
    exportSchema = true,
)
abstract class ResQMeshDatabase : RoomDatabase() {
    abstract fun relayFrameDao(): RelayFrameDao
    abstract fun metricEventDao(): MetricEventDao
    abstract fun verifiedAlertDao(): VerifiedAlertDao
    abstract fun ownSosStatusDao(): OwnSosStatusDao

    companion object {
        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `verified_alerts` (
                        `dedupHash` TEXT NOT NULL,
                        `domainTag` INTEGER NOT NULL,
                        `alertSeq` INTEGER NOT NULL,
                        `severityCode` INTEGER NOT NULL,
                        `title` TEXT NOT NULL,
                        `body` TEXT NOT NULL,
                        `districtCode` TEXT NOT NULL,
                        `lang` TEXT NOT NULL,
                        `createdAtSec` INTEGER NOT NULL,
                        `expiresAtSec` INTEGER NOT NULL,
                        `signerKeyIdHex` TEXT NOT NULL,
                        `verifiedAtMs` INTEGER NOT NULL,
                        PRIMARY KEY(`dedupHash`)
                    )
                    """.trimIndent(),
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_verified_alerts_domainTag_createdAtSec` ON `verified_alerts` (`domainTag`, `createdAtSec`)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `own_sos_status` (
                        `dedupHash` TEXT NOT NULL,
                        `domainTag` INTEGER NOT NULL,
                        `ackTokenHex` TEXT NOT NULL,
                        `sosTypeCode` INTEGER NOT NULL,
                        `injuryCode` INTEGER NOT NULL,
                        `headcount` INTEGER NOT NULL,
                        `textNote` TEXT NOT NULL,
                        `locationSummary` TEXT NOT NULL,
                        `statusStep` INTEGER NOT NULL,
                        `createdAtSec` INTEGER NOT NULL,
                        `expiresAtSec` INTEGER NOT NULL,
                        `clockSuspect` INTEGER NOT NULL,
                        `powElapsedMs` INTEGER NOT NULL,
                        `ackNote` TEXT NOT NULL,
                        PRIMARY KEY(`dedupHash`)
                    )
                    """.trimIndent(),
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_own_sos_status_domainTag_createdAtSec` ON `own_sos_status` (`domainTag`, `createdAtSec`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_own_sos_status_ackTokenHex` ON `own_sos_status` (`ackTokenHex`)")
            }
        }

        fun build(context: Context): ResQMeshDatabase {
            return Room.databaseBuilder(
                context.applicationContext,
                ResQMeshDatabase::class.java,
                "resqmesh_phase2.db",
            )
                .addMigrations(MIGRATION_1_2)
                .build()
        }
    }
}
