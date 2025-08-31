#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <limits.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>

#define MAX_REGION_SIZE (1024 * 1024 * 10) // 10 MB

int is_numeric(const char *str) {
    while (*str) {
        if (!isdigit(*str++)) return 0;
    }
    return 1;
}

void search_process_memory(pid_t pid, const char *target_string, size_t target_len) {
    char maps_path[64], mem_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", pid);

    FILE *maps = fopen(maps_path, "r");
    if (!maps) return;

    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == -1) {
        fclose(maps);
        return;
    }
    waitpid(pid, NULL, 0);

    FILE *mem = fopen(mem_path, "r");
    if (!mem) {
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        fclose(maps);
        return;
    }

    char line[512];
    while (fgets(line, sizeof(line), maps)) {
        unsigned long start, end;
        char perms[5] = {0};

        if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3)
            continue;

        if (perms[0] != 'r') // Skip segments we can't read
            continue;

        unsigned long len = end - start;

        if (len == 0 || len > MAX_REGION_SIZE)
            continue;

        char *buffer = (char *)malloc(len);
        if (!buffer)
            continue;

        if (fseeko(mem, start, SEEK_SET) != 0) {
            free(buffer);
            continue;
        }

        size_t bytesRead = fread(buffer, 1, len, mem);
        for (size_t i = 0; i + target_len <= bytesRead; ++i) {
            if (memcmp(buffer + i, target_string, target_len) == 0) {
                printf("[+] Found string in PID %d at 0x%lx\n", pid, start + i);
                free(buffer);
                fclose(mem);
                fclose(maps);
                ptrace(PTRACE_DETACH, pid, NULL, NULL);
                return;
            }
        }

        free(buffer);
    }

    fclose(mem);
    fclose(maps);
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <target string>\n", argv[0]);
        return 1;
    }

    const char *target_string = argv[1];
    size_t target_len = strlen(target_string);

    DIR *proc = opendir("/proc");
    struct dirent *entry;

    if (!proc) {
        perror("opendir /proc");
        return 1;
    }

    while ((entry = readdir(proc)) != NULL) {
        if (entry->d_type == DT_DIR && is_numeric(entry->d_name)) {
            pid_t pid = atoi(entry->d_name);
            search_process_memory(pid, target_string, target_len);
        }
    }

    closedir(proc);
    return 0;
}
