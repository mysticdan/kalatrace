#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "storage.h"

static int test_binary(char const *const path, char *const argv[], int expected_exit)
{
    int status;
    pid_t pid;
    pid_t ret;

    pid = fork();

    if (pid == -1) {
        perror("fork");
        return -1;
    }

    if (pid == 0) {
        execv(path, argv);
        perror("execv");
        _exit(127);
    }

    do {
        ret = waitpid(pid, &status, 0);
    } while (ret == -1 && errno == EINTR);

    if (ret == -1) {
        perror("waitpid");
        return -1;
    }

    if (WIFSIGNALED(status)) {
        fprintf(stderr, "[FAIL] Terminated by signal: %d\n", WTERMSIG(status));
        fflush(stderr);
        return -1;
    }

    if (!WIFEXITED(status)) {
        fprintf(stderr, "[FAIL] Abnormal termination\n");
        fflush(stderr);
        return -1;
    }

    int actual_exit = WEXITSTATUS(status);

    if (actual_exit != expected_exit) {
        fprintf(stderr, "[FAIL] Expected: %d, actual: %d\n", expected_exit, actual_exit);
        fflush(stderr);
        return -1;
    }

    printf("[PASS] Exit code: %d\n", actual_exit);

    return 0;
}

static int insert_25_alerts(struct kalatrace_storage *storage)
{
    if (storage == NULL || storage->db == NULL || storage->unusable) {
        fprintf(stderr, "Invalid storage or database pointer in insert_25_alerts\n");
        fflush(stderr);
        return SQLITE_MISUSE;
    }

    struct kalatrace_alert *alerts[25];
    for (int i = 0; i < 25; i++) {
        alerts[i] = calloc(1, sizeof(struct kalatrace_alert));
        if (alerts[i] == NULL) {
            fprintf(stderr, "Failed to allocate memory for alert %d\n", i);
            for (int j = 0; j < i; j++) {
                free(alerts[j]);
            }
            fflush(stderr);
            return SQLITE_NOMEM;
        }
        alerts[i]->timestamp_ns = 1700000000000000000 + i;
        snprintf(alerts[i]->rule_id, KALATRACE_RULE_ID_LEN, "EXEC_SHELL_BY_SERVER_PROCESS");
        switch (i % 4) {
            case 0:
                snprintf(alerts[i]->severity, KALATRACE_SEVERITY_LEN, "CRITICAL");
                break;
            case 1:
                snprintf(alerts[i]->severity, KALATRACE_SEVERITY_LEN, "HIGH");
                break;
            case 2:
                snprintf(alerts[i]->severity, KALATRACE_SEVERITY_LEN, "MEDIUM");
                break;
            case 3:
                snprintf(alerts[i]->severity, KALATRACE_SEVERITY_LEN, "LOW");
                break;
        }
        snprintf(alerts[i]->message, KALATRACE_ALERT_MSG_LEN, "Shell process spawned by server process");
        alerts[i]->event_type = 1;
        alerts[i]->pid = 1000 + i;
        alerts[i]->ppid = 999;
        alerts[i]->uid = 1000;
        alerts[i]->gid = 1000;
        snprintf(alerts[i]->comm, sizeof(alerts[i]->comm), "sh");
        snprintf(alerts[i]->parent_comm, sizeof(alerts[i]->parent_comm), "nginx");
        snprintf(alerts[i]->path, sizeof(alerts[i]->path), "/tmp/shell_%d", i);
        snprintf(alerts[i]->exe_path, sizeof(alerts[i]->exe_path), "/bin/bash");
    }

    int rc = storage_insert_alert(storage, alerts, 25);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to insert 25 alerts into database: %s\n", sqlite3_errmsg(storage->db));
        for (int i = 0; i < 25; i++) {
            free(alerts[i]);
        }
        fflush(stderr);
        return rc;
    }

    for (int i = 0; i < 25; i++) {
        free(alerts[i]);
    }

    return SQLITE_OK;
}

static int check_empty_database(char const *const binary, char *const argv[])
{
    int expected_exit = 0;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_empty_database: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_empty_database: Passed\033[0m\n");
    return 0;
}

static int check_default_limit(char const *const binary, char *const argv[])
{
    int expected_exit = 0;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_default_limit: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_default_limit: Passed\033[0m\n");
    return 0;
}

static int check_limit_5(char const *const binary, char *const argv[])
{
    int expected_exit = 0;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_limit_5: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_limit_5: Passed\033[0m\n");
    return 0;
}

static int check_argument_0(char const *const binary, char *const argv[])
{
    int expected_exit = 255;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_argument_0: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_argument_0: Passed\033[0m\n");
    return 0;
}

static int check_argument_1001(char const *const binary, char *const argv[])
{
    int expected_exit = 255;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_argument_1001: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_argument_1001: Passed\033[0m\n");
    return 0;
}

static int check_argument_negative(char const *const binary, char *const argv[])
{
    int expected_exit = 255;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_argument_negative: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_argument_negative: Passed\033[0m\n");
    return 0;
}

static int check_argument_non_integer(char const *const binary, char *const argv[])
{
    int expected_exit = 255;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_argument_non_integer: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_argument_non_integer: Passed\033[0m\n");
    return 0;
}

static int check_argument_float(char const *const binary, char *const argv[])
{
    int expected_exit = 255;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_argument_float: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_argument_float: Passed\033[0m\n");
    return 0;
}

static int check_argument_extra(char const *const binary, char *const argv[])
{
    int expected_exit = 255;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_argument_extra: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_argument_extra: Passed\033[0m\n");
    return 0;
}

static int check_argument_missing(char const *const binary, char *const argv[])
{
    int expected_exit = 255;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_argument_missing: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_argument_missing: Passed\033[0m\n");
    return 0;
}

static int check_invalid_database(char const *const binary, char *const argv[])
{
    int expected_exit = 14;
    if (test_binary(binary, argv, expected_exit) != 0) {
        printf("\033[1;31mcheck_invalid_database: Failed\033[0m\n");
        return -1;
    }

    printf("\033[1;32mcheck_invalid_database: Passed\033[0m\n");
    return 0;
}

int main()
{
    char path[] = "/tmp/test-list-alerts-XXXXXX";
    int fd = mkstemp(path);
    if (fd == -1) {
        perror("mkstemp");
        return 1;
    }
    if (close(fd) != 0) {
        perror("close");
        unlink(path);
        return 1;
    }

    struct kalatrace_storage *storage = calloc(1, sizeof(struct kalatrace_storage));
    if (storage == NULL) {
        fprintf(stderr, "Failed to allocate memory for storage\n");
        unlink(path);
        fflush(stderr);
        return -1;
    }

    int rc = storage_init(storage, path);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to initialize storage with database: %s\n", path);
        free(storage);
        unlink(path);
        return rc;
    }

    char const *const cli = getenv("KALATRACE_CLI");
    char const *const binary_path = cli && *cli ? cli : "../../build/tests/kalatracectl";
    char *const empty_database[] = {"kalatracectl", "list-alerts", path, NULL};
    char *const default_limit[] = {"kalatracectl", "list-alerts", path, NULL};
    char *const limit_5[] = {"kalatracectl", "list-alerts", path, "5", NULL};
    char *const argument_0[] = {"kalatracectl", "list-alerts", path, "0", NULL};
    char *const argument_1001[] = {"kalatracectl", "list-alerts", path, "1001", NULL};
    char *const argument_negative[] = {"kalatracectl", "list-alerts", path, "-5", NULL};
    char *const argument_non_integer[] = {"kalatracectl", "list-alerts", path, "abc", NULL};
    char *const argument_float[] = {"kalatracectl", "list-alerts", path, "10.5", NULL};
    char *const argument_extra[] = {"kalatracectl", "list-alerts", path, "20", "extra", NULL};
    char *const argument_missing[] = {"kalatracectl", "list-alerts", NULL};
    char *const invalid_database[] = {"kalatracectl", "list-alerts", "/tmp/database", NULL};

    if(check_empty_database(binary_path, empty_database) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if (insert_25_alerts(storage) != SQLITE_OK) {
        fprintf(stderr, "Failed to insert 25 alerts into database: %s\n", sqlite3_errmsg(storage->db));
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_default_limit(binary_path, default_limit) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_limit_5(binary_path, limit_5) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_argument_0(binary_path, argument_0) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_argument_1001(binary_path, argument_1001) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_argument_negative(binary_path, argument_negative) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_argument_non_integer(binary_path, argument_non_integer) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }  
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_argument_float(binary_path, argument_float) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_argument_extra(binary_path, argument_extra) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_argument_missing(binary_path, argument_missing) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    if(check_invalid_database(binary_path, invalid_database) != 0) {
        int close_rc = storage_close(storage);
        if (close_rc != SQLITE_OK) {
            fprintf(stderr, "Failed to close storage\n");
        }
        free(storage);
        unlink(path);
        fflush(stderr);
        return -1;
    }

    rc = storage_close(storage);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Failed to close storage\n");
        free(storage);
        unlink(path);
        fflush(stderr);
        return rc;
    }

    free(storage);
    unlink(path);
    return 0;
}
