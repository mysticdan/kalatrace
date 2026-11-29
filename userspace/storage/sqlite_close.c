#include "storage.h"

int storage_close(struct kalatrace_storage *storage) {
    if (storage == NULL || storage->db == NULL) {
        fprintf(stderr, "Invalid storage or database pointer in storage_close\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }

    sqlite3_stmt *stmt = NULL;

    while ((stmt = sqlite3_next_stmt(storage->db, stmt)) != NULL) {
        fprintf(stderr,"[LEAK DETECTOR] Unfinalized statement: %s\n",sqlite3_sql(stmt));
        fflush(stderr);
    }

    int rc = sqlite3_close(storage->db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to close database: %s\n", sqlite3_errmsg(storage->db));
        fflush(stderr);
        return rc;
    }

    storage->db = NULL;
    storage->unusable = false;
    return SQLITE_OK;
}
