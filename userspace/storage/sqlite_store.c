#include "storage.h"

int storage_count_alerts(struct kalatrace_storage *storage, uint64_t *out_count)
{
    if (storage == NULL || storage->db == NULL || storage->unusable || out_count == NULL) {
        fprintf(stderr, "Invalid arguments to storage_count_alerts\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }

    const char *sql = "SELECT COUNT(*) FROM alerts;";
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(storage->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to prepare statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        fflush(stderr);
        return rc;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        fprintf(stderr, "Failed to step statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
        }
        fflush(stderr);
        return rc;
    }

    uint64_t result = (uint64_t)sqlite3_column_int64(stmt, 0);

    rc = sqlite3_finalize(stmt);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to finalize statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        fflush(stderr);
        return rc;
    }

    *out_count = result;

    return SQLITE_OK;
}

int storage_count_alerts_by_severity(struct kalatrace_storage *storage, const char *severity, uint64_t *out_count)
{
    if (storage == NULL || storage->db == NULL || storage->unusable || severity == NULL || out_count == NULL) {
        fprintf(stderr, "Invalid arguments to storage_count_alerts_by_severity\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }

    const char *sql = "SELECT COUNT(*) FROM alerts WHERE severity = ?;";
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(storage->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to prepare statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        fflush(stderr);
        return rc;
    }

    rc = sqlite3_bind_text(stmt, 1, severity, -1, SQLITE_STATIC);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to bind severity: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
        }
        fflush(stderr);
        return rc;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
        }
        fflush(stderr);
        return rc;
    }

    uint64_t result = (uint64_t)sqlite3_column_int64(stmt, 0);

    rc = sqlite3_finalize(stmt);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to finalize statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        fflush(stderr);
        return rc;
    }

    *out_count = result;

    return SQLITE_OK;
}

int storage_insert_alert(struct kalatrace_storage *storage, struct kalatrace_alert **alerts, const int count_alerts)
{
    if (storage == NULL || storage->db == NULL || storage->unusable || alerts == NULL || count_alerts <= 0) {
        fprintf(stderr, "Invalid arguments to storage_insert_alert\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }

    for (int i = 0; i < count_alerts; i++) {
        if (alerts[i] == NULL) {
            fprintf(stderr, "Alert at index %d is NULL\n", i);
            fflush(stderr);
            return SQLITE_MISUSE;
        }
    }

    const char *sql = 
        "INSERT INTO alerts (timestamp_ns, rule_id, severity, message, event_type, pid, ppid, uid, gid, comm, parent_comm, path, exe_path) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(storage->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to prepare statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        fflush(stderr);
        return rc;
    }

    rc = non_row_exec_sql(storage->db, "BEGIN IMMEDIATE;");
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to begin transaction: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
        }
        fflush(stderr);
        return rc;
    }

    for (int i = 0; i < count_alerts; i++) {
        struct kalatrace_alert *alert = alerts[i];

        if (alert->timestamp_ns > INT64_MAX) {
            fprintf(stderr, "Timestamp exceeds INT64_MAX: %" PRIu64 "\n", alert->timestamp_ns);
            
            rc = SQLITE_TOOBIG;
            goto rollback;
        }

        rc = sqlite3_bind_int64(stmt, 1, (sqlite3_int64)alert->timestamp_ns);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind timestamp for alert: %" PRIu64 " (rc=%d): %s\n", alert->timestamp_ns, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_text(stmt, 2, alert->rule_id, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind rule_id for alert: %s (rc=%d): %s\n", alert->rule_id, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_text(stmt, 3, alert->severity, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind severity for alert: %s (rc=%d): %s\n", alert->severity, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_text(stmt, 4, alert->message, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind message for alert: %s (rc=%d): %s\n", alert->message, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_int64(stmt, 5, alert->event_type);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind event_type for alert: %u (rc=%d): %s\n", alert->event_type, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_int64(stmt, 6, alert->pid);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind pid for alert: %u (rc=%d): %s\n", alert->pid, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_int64(stmt, 7, alert->ppid);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind ppid for alert: %u (rc=%d): %s\n", alert->ppid, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_int64(stmt, 8, alert->uid);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind uid for alert: %u (rc=%d): %s\n", alert->uid, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_int64(stmt, 9, alert->gid);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind gid for alert: %u (rc=%d): %s\n", alert->gid, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_text(stmt, 10, alert->comm, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind comm for alert: %s (rc=%d): %s\n", alert->comm, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_text(stmt, 11, alert->parent_comm, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind parent_comm for alert: %s (rc=%d): %s\n", alert->parent_comm, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_text(stmt, 12, alert->path, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind path for alert: %s (rc=%d): %s\n", alert->path, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    
        rc = sqlite3_bind_text(stmt, 13, alert->exe_path, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to bind exe_path for alert: %s (rc=%d): %s\n", alert->exe_path, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }

        rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) {
            fprintf(stderr, "Failed to insert alert: %" PRIu64 " (rc=%d): %s\n", alert->timestamp_ns, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }

        rc = sqlite3_reset(stmt);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to reset statement after inserting alert: %" PRIu64 " (rc=%d): %s\n", alert->timestamp_ns, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }

        rc = sqlite3_clear_bindings(stmt);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Failed to clear bindings after inserting alert: %" PRIu64 " (rc=%d): %s\n", alert->timestamp_ns, rc, sqlite3_errmsg(storage->db));
            goto rollback;
        }
    }

    rc = sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_OK) {
        goto rollback;
    }

    rc = non_row_exec_sql(storage->db, "COMMIT;");
    if (rc != SQLITE_OK) {
        goto rollback;
    }
    return SQLITE_OK;

rollback:
    /* Preserve the operation error independently of all cleanup results. */
    fprintf(stderr, "Error in storage_insert_alert: %s (rc=%d)\n", sqlite3_errstr(rc), rc);
    int finalize_rc = sqlite3_finalize(stmt);
    stmt = NULL;
    if (finalize_rc != SQLITE_OK) {
        fprintf(stderr, "Finalize during cleanup: %s (rc=%d)\n", sqlite3_errstr(finalize_rc), finalize_rc);
    }
    int rollback_rc = storage_rollback_transaction(storage);
    if (rollback_rc != SQLITE_OK) {
        storage->unusable = true;
        fprintf(stderr, "Rollback during cleanup failed (rc=%d)\n", rollback_rc);
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Storage remains unusable: close failed (rc=%d)\n", close_rc);
        }
    }
    fflush(stderr);
    return rc;
}

static int alerts_append(struct kalatrace_alert_result **alerts, size_t *count, size_t *capacity, struct kalatrace_alert_result *new_alert) {
    if (alerts == NULL || count == NULL || capacity == NULL || new_alert == NULL) {
        fprintf(stderr, "Invalid arguments to alerts_append\n");
        fflush(stderr);
        return -1;
    }

    if (*count < 0 || *capacity < 0) {
        fprintf(stderr, "Count or capacity is negative in alerts_append\n");
        fflush(stderr);
        return -1;
    }

    if (*count > *capacity) {
        fprintf(stderr, "Count exceeds capacity in alerts_append\n");
        fflush(stderr);
        return -1;
    }
    
    if (*count == *capacity) {
        size_t new_capacity = (*capacity == 0) ? 4 : (*capacity * 2);
        struct kalatrace_alert_result *tmp = realloc(*alerts, new_capacity * sizeof(struct kalatrace_alert_result));
        if (tmp == NULL) {
            fprintf(stderr, "Failed to allocate memory for alerts array (new_capacity=%zu)\n", new_capacity);
            fflush(stderr);
            return -1;
        }
        *alerts = tmp;
        *capacity = new_capacity;
    }

    (*alerts)[*count] = *new_alert;
    (*count)++;
    return 0;
}

int storage_list_alerts(struct kalatrace_storage *storage, struct kalatrace_alert_result **alerts, const size_t max_alerts, size_t *out_count)
{
    if (storage == NULL || storage->db == NULL || storage->unusable || alerts == NULL || max_alerts <= 0 || max_alerts > 1000 || out_count == NULL) {
        fprintf(stderr, "Invalid arguments to storage_list_alerts\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }

    const char *sql = "SELECT id, timestamp_ns, rule_id, severity, message, pid, comm, parent_comm FROM alerts ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(storage->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to prepare statement: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        fflush(stderr);
        return rc;
    }

    rc = sqlite3_bind_int(stmt, 1, (int)max_alerts);
    if (rc != SQLITE_OK) {
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement after binding failure: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
        }
        fflush(stderr);
        return rc;
    }

    struct kalatrace_alert_result *alert_array = calloc(1, sizeof(struct kalatrace_alert_result));
    if (alert_array == NULL) {
        fprintf(stderr, "Failed to allocate memory for alert array\n");
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement after allocation failure: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
        }
        fflush(stderr);
        return -1;
    }

    size_t count = 0;
    size_t capacity = 0;

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && count < max_alerts) {
        struct kalatrace_alert_result alert;
        alert.id = (int64_t)sqlite3_column_int64(stmt, 0);
        alert.timestamp_ns = (uint64_t)sqlite3_column_int64(stmt, 1);
        snprintf(alert.rule_id, KALATRACE_RULE_ID_LEN, "%s", (const char *)sqlite3_column_text(stmt, 2));
        snprintf(alert.severity, KALATRACE_SEVERITY_LEN, "%s", (const char *)sqlite3_column_text(stmt, 3));
        snprintf(alert.message, KALATRACE_ALERT_MSG_LEN, "%s", (const char *)sqlite3_column_text(stmt, 4));
        alert.pid = (uint32_t)sqlite3_column_int(stmt, 5);
        snprintf(alert.comm, sizeof(alert.comm), "%s", (const char *)sqlite3_column_text(stmt, 6));
        snprintf(alert.parent_comm, sizeof(alert.parent_comm), "%s", (const char *)sqlite3_column_text(stmt, 7));

        if (alerts_append(&alert_array, &count, &capacity, &alert) != 0) {
            fprintf(stderr, "Failed to append alert to array\n");
            int final_rc = sqlite3_finalize(stmt);
            if (final_rc != SQLITE_OK) {
                fprintf(stderr, "Failed to finalize statement after appending failure: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
            }
            fflush(stderr);
            free(alert_array);
            return -1;
        }
    }

    if (rc != SQLITE_DONE) {
        fprintf(stderr, "Error while fetching alerts: %s (rc=%d)\n", sqlite3_errstr(rc), rc);
        int final_rc = sqlite3_finalize(stmt);
        if (final_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to finalize statement after fetching failure: %s (rc=%d)\n", sqlite3_errmsg(storage->db), final_rc);
        }
        fflush(stderr);
        free(alert_array);
        return SQLITE_ERROR;
    }

    rc = sqlite3_finalize(stmt);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to finalize statement after successful fetching: %s (rc=%d)\n", sqlite3_errmsg(storage->db), rc);
        fflush(stderr);
        free(alert_array);
        return rc;
    }

    *out_count = count;
    *alerts = alert_array;
    return SQLITE_OK;
}
