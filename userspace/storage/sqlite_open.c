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

    const char *pragmas = 
        "PRAGMA locking_mode=NORMAL;"
        "PRAGMA trusted_schema=OFF;"
        "PRAGMA query_only=ON;";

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
        fprintf(stderr, "Failed to open database: %s\n", db_path);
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
        return rc;
    }

    storage->unusable = false;
    printf("Database open successfully at %s.\n", db_path);

    return SQLITE_OK;
}
