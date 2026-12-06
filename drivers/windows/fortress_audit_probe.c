#include <windows.h>
#include <fltuser.h>
#include <stdio.h>
#include <wchar.h>
#include "fortress_audit.h"

int wmain(int argc, wchar_t **argv)
{
    HANDLE port = NULL;
    FORTRESS_HEADER hello = {FORTRESS_WIRE_VERSION, FORTRESS_HELLO, sizeof(hello)};
    FORTRESS_HEADER query = {FORTRESS_WIRE_VERSION, FORTRESS_COUNTERS, sizeof(query)};
    FORTRESS_AUDIT_COUNTERS counters = {0};
    FORTRESS_SCOPE_MESSAGE scope = {0};
    DWORD received = 0;
    HRESULT result;
    size_t length;
    unsigned index;
    if (argc != 2 || (length = wcslen(argv[1])) >= FORTRESS_SCOPE_CHARS) {
        fwprintf(stderr, L"Usage: FortressAuditProbe.exe NORMALIZED_NT_DIRECTORY\n");
        return 2;
    }
    result = FilterConnectCommunicationPort(FORTRESS_PORT_NAME, 0, &hello, sizeof(hello), NULL, &port);
    if (FAILED(result)) {
        fwprintf(stderr, L"FilterConnectCommunicationPort HRESULT=0x%08lx\n", (ULONG)result);
        return 1;
    }
    scope.Header.Version = FORTRESS_WIRE_VERSION;
    scope.Header.Command = FORTRESS_SCOPE;
    scope.Header.Bytes = sizeof(scope);
    scope.LifetimeSeconds = 30;
    scope.PathChars = (USHORT)length;
    memcpy(scope.Path, argv[1], length * sizeof(WCHAR));
    result = FilterSendMessage(port, &scope, sizeof(scope), NULL, 0, &received);
    if (SUCCEEDED(result)) {
        wprintf(L"Collecting audit counts for 30 seconds\n");
        Sleep(30000);
        result = FilterSendMessage(port, &query, sizeof(query), &counters, sizeof(counters), &received);
    }
    CloseHandle(port);
    if (FAILED(result) || received != sizeof(counters) || counters.Bytes != sizeof(counters) ||
        counters.Version != FORTRESS_WIRE_VERSION || counters.AuditOnly != 1) {
        fwprintf(stderr, L"FilterSendMessage or protocol check failed HRESULT=0x%08lx\n", (ULONG)result);
        return 1;
    }
    for (index = 0; index < FORTRESS_OPERATION_COUNT; ++index) {
        wprintf(L"operation=%u completed=%llu\n", index, counters.Completed[index]);
    }
    return 0;
}
