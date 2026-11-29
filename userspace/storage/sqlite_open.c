#include "storage.h"

static int open_database_read(const char* database_path, sqlite3 **db) 
{
    int flags = 
        SQLITE_OPEN_READONLY |
        SQLITE_OPEN_FULLMUTEX |
        SQLITE_OPEN_PRIVATECACHE |
        SQLITE_OPEN_NOFOLLOW;

    int rc = sqlite3_open_v2(database_path, db, flags, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Cannot open database: %s\n", sqlite3_errmsg(*db));
        if (*db != NULL) {
            int close_rc = sqlite3_close(*db);
            if (close_rc != SQLITE_OK) {
                fprintf(stderr, "Failed to close database after open failure: %s\n", sqlite3_errmsg(*db));
            }
            *db = NULL;
        }
        fflush(stderr);
        return rc;
    }
    return SQLITE_OK;
}

static int enable_wal(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;

    const char *sql = "PRAGMA journal_mode=WAL;";

    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to prepare WAL pragma: %s\n", sqlite3_errmsg(db));
        fflush(stderr);
        return rc;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        fprintf(stderr, "Failed to set WAL mode: %s\n", sqlite3_errmsg(db));
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement after WAL step failure: %s\n", sqlite3_errmsg(db));
        }
        fflush(stderr);
        return rc;
    }

    const unsigned char *mode = sqlite3_column_text(stmt, 0);
    if (mode == NULL || strcmp((const char *)mode, "wal") != 0) {
        fprintf(stderr, "WAL mode not enabled: %s\n", mode != NULL ? (const char *)mode : "(null)");
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement after WAL mode check failure: %s\n", sqlite3_errmsg(db));
        }
        fflush(stderr);
        return SQLITE_ERROR;
    }

    printf("journal_mode: %s.\n", mode);

    rc = sqlite3_finalize(stmt);
    
    return rc;
}

static int configure_database(sqlite3 *db) 
{   

    int rc = sqlite3_busy_timeout(db, 5000);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to set busy timeout: %s\n", sqlite3_errmsg(db));
        fflush(stderr);
        return rc;
    }

    rc = sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to set defensive mode: %s\n", sqlite3_errmsg(db));
        fflush(stderr);
        return rc;
    }

    rc = sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to set trusted schema: %s\n", sqlite3_errmsg(db));
        fflush(stderr);
        return rc;
    }

    rc = enable_wal(db);
    if (rc != SQLITE_OK) {
        return rc;
    }

    const char *pragmas = 
        "PRAGMA synchronous=FULL;"
        "PRAGMA foreign_keys=ON;"
        "PRAGMA locking_mode=NORMAL;"
        "PRAGMA trusted_schema=OFF;"
        "PRAGMA wal_autocheckpoint=1000;";

    rc = non_row_exec_sql(db, pragmas);
    if (rc != SQLITE_OK) {
        return rc;
    }

    return SQLITE_OK;
}

int storage_open_read(struct kalatrace_storage *storage, const char *db_path) {
    if (storage == NULL) {
        fprintf(stderr, "Storage pointer is NULL\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }
    
    if (db_path == NULL) {
        fprintf(stderr, "Database path is NULL\n");
        fflush(stderr);
        return SQLITE_ERROR;
    }

    if (storage->db != NULL) {
        fprintf(stderr, "Storage database pointer is not NULL\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }
    storage->unusable = true;

    int rc = open_database_read(db_path, &storage->db);
    if (rc != SQLITE_OK) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage after open failure\n");
        }
        fflush(stderr);
        return rc;
    }

    rc = configure_database(storage->db);
    if (rc != SQLITE_OK) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage after configuration failure\n");
        }
        fflush(stderr);
        storage->db = NULL;
        return rc;
    }

    storage->unusable = false;
    printf("Database open successfully at %s.\n", db_path);

    return SQLITE_OK;
}
