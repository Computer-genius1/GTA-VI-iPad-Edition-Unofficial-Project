/*
 * Minimal Win64 console program used as an open, self-built test fixture for the
 * guest engine. It needs no C runtime: it imports only kernel32 GetStdHandle,
 * WriteFile and ExitProcess. Rebuild with tests/fixtures/win64/build.sh.
 */
#include <windows.h>

static const char message[] = "Hello from a real Win64 PE running in the guest engine!\n";

void start(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    BOOL ok = WriteFile(out, message, (DWORD)(sizeof(message) - 1), &written, NULL);
    ExitProcess(ok && written == sizeof(message) - 1 ? 0 : 1);
}
