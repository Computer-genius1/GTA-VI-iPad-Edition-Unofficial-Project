/*
 * Win64 console program built with MinGW-w64's normal C runtime startup (msvcrt.dll).
 * Exercises CRT startup (TLS callback, __getmainargs, _initterm, locks), the guest heap,
 * string functions and formatted output. Rebuild with tests/fixtures/win64/build.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    char *buffer = malloc(32);
    if (buffer == NULL) {
        return 2;
    }
    strcpy(buffer, "heap");
    printf("Hello from the C runtime: argc=%d %s %d\n", argc, buffer, 6 * 7);
    free(buffer);
    return 0;
}
