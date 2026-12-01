#define _GNU_SOURCE
#include <gnu/libc-version.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifndef __aarch64__
#error "The ABI smoke must be compiled for AArch64"
#endif

int main(void) {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0)
        return 1;
    /* Add one glibc 2.35 file action, then discard it. No process is launched. */
    int result = posix_spawn_file_actions_addtcsetpgrp_np(&actions, STDIN_FILENO);
    if (posix_spawn_file_actions_destroy(&actions) != 0 || result != 0)
        return 2;
    printf("isa=aarch64 glibc=%s\n", gnu_get_libc_version());
    FILE *release = fopen("/etc/os-release", "r");
    if (release == NULL)
        return 3;
    char line[256];
    while (fgets(line, sizeof(line), release)) {
        if (strncmp(line, "ID=", 3) == 0 || strncmp(line, "VERSION_ID=", 11) == 0)
            fputs(line, stdout);
    }
    fclose(release);
    return strcmp(gnu_get_libc_version(), "2.35") != 0;
}
