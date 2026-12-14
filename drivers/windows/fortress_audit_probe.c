#include <windows.h>
#include <fltuser.h>
#include <stddef.h>
#include <stdio.h>
#include <wchar.h>
#include "fortress_audit.h"

#pragma comment(lib, "Advapi32.lib")

_Static_assert(sizeof(FORTRESS_HEADER) == 12, "header ABI");
_Static_assert(sizeof(FORTRESS_SCOPE_MESSAGE) == 1044, "scope ABI");
_Static_assert(sizeof(FORTRESS_SCOPE_ROOT) == 1028, "scope root ABI");
_Static_assert(sizeof(FORTRESS_SCOPE_SET_MESSAGE) == 16468, "scope set ABI");
_Static_assert(offsetof(FORTRESS_SCOPE_MESSAGE, Path) == 18, "scope path offset");
_Static_assert(sizeof(FORTRESS_AUDIT_COUNTERS) == 96, "counters ABI");
_Static_assert(sizeof(FORTRESS_READ_MESSAGE) == 32, "read ABI");
_Static_assert(sizeof(FORTRESS_EVENT) == 64, "event ABI");
_Static_assert(offsetof(FORTRESS_EVENT, File) == 40, "event file token offset");
_Static_assert(sizeof(FORTRESS_BATCH) == 1064, "batch ABI");

static void PrintFileToken(ULONGLONG volumeSerial, const UCHAR *fileId)
{
    size_t byte;
    wprintf(L"volume=%016llx file_id=", volumeSerial);
    for (byte = 0; byte < sizeof(FILE_ID_128); ++byte) {
        wprintf(L"%02x", (unsigned int)fileId[byte]);
    }
    wprintf(L"\n");
}

static int QueryFileToken(const wchar_t *path)
{
    FILE_ID_INFO identity;
    HANDLE file = CreateFileW(path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"Could not open fixture for attribute access, error=%lu\n", GetLastError());
        return 1;
    }
    if (!GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity))) {
        fwprintf(stderr, L"Could not query fixture identity, error=%lu\n", GetLastError());
        CloseHandle(file);
        return 1;
    }
    CloseHandle(file);
    PrintFileToken(identity.VolumeSerialNumber, identity.FileId.Identifier);
    return 0;
}

static BOOL PrintSystemIdentity(FILE *diagnostics)
{
    union {
        TOKEN_USER user;
        BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } token;
    DWORD required = 0;
    if (!GetTokenInformation(GetCurrentProcessToken(), TokenUser, token.buffer, sizeof(token.buffer), &required)) {
        fwprintf(diagnostics, L"Could not read audit client token, error=%lu\n", GetLastError());
        return FALSE;
    }
    wprintf(L"local_system=%u\n", (unsigned int)IsWellKnownSid(token.user.User.Sid, WinLocalSystemSid));
    return TRUE;
}

static HRESULT ConnectAuditPort(HANDLE *port)
{
    FORTRESS_HEADER hello = {FORTRESS_WIRE_VERSION, FORTRESS_HELLO, sizeof(hello)};
    return FilterConnectCommunicationPort(FORTRESS_PORT_NAME, 0, &hello, sizeof(hello), NULL, port);
}

static int VerifyPort(void)
{
    FORTRESS_HEADER query = {FORTRESS_WIRE_VERSION, FORTRESS_COUNTERS, sizeof(query)};
    FORTRESS_AUDIT_COUNTERS counters = {0};
    HANDLE primary = NULL;
    HANDLE second = NULL;
    DWORD received = 0;
    HRESULT admission = ConnectAuditPort(&primary);
    if (FAILED(admission)) {
        wprintf(L"primary=0x%08lx\n", (ULONG)admission);
        return 1;
    }
    HRESULT concurrent = ConnectAuditPort(&second);
    if (SUCCEEDED(concurrent)) {
        CloseHandle(second);
    }
    query.Version = FORTRESS_WIRE_VERSION + 1;
    HRESULT wrongVersion = FilterSendMessage(primary, &query, sizeof(query),
        &counters, sizeof(counters), &received);
    query.Version = FORTRESS_WIRE_VERSION;
    HRESULT shortMessage = FilterSendMessage(primary, &query, sizeof(query) - 1,
        &counters, sizeof(counters), &received);
    CloseHandle(primary);

    HRESULT reconnect = ConnectAuditPort(&second);
    HRESULT valid = E_FAIL;
    if (SUCCEEDED(reconnect)) {
        received = 0;
        valid = FilterSendMessage(second, &query, sizeof(query),
            &counters, sizeof(counters), &received);
        CloseHandle(second);
    }
    wprintf(L"primary=0x%08lx concurrent=0x%08lx version=0x%08lx short=0x%08lx reconnect=0x%08lx valid=0x%08lx\n",
        (ULONG)admission, (ULONG)concurrent, (ULONG)wrongVersion, (ULONG)shortMessage,
        (ULONG)reconnect, (ULONG)valid);
    return FAILED(concurrent) && wrongVersion == HRESULT_FROM_WIN32(ERROR_REVISION_MISMATCH) &&
        shortMessage == E_INVALIDARG && SUCCEEDED(valid) && received == sizeof(counters) &&
        counters.Version == FORTRESS_WIRE_VERSION && counters.Bytes == sizeof(counters) &&
        counters.AuditOnly == 1 && counters.ScopeValid == 0 ? 0 : 1;
}

static HRESULT PrintSample(HANDLE port, const FORTRESS_AUDIT_COUNTERS *counters)
{
    FORTRESS_READ_MESSAGE request = {
        {FORTRESS_WIRE_VERSION, FORTRESS_READ, sizeof(FORTRESS_READ_MESSAGE)},
        0, counters->Generation, counters->Evicted
    };
    ULONGLONG observed = 0;
    ULONGLONG previous = counters->LastSequence;
    unsigned page;
    for (page = 0; page < FORTRESS_RING_CAPACITY / FORTRESS_BATCH_CAPACITY &&
                   request.AfterSequence < counters->LastSequence; ++page) {
        FORTRESS_BATCH batch = {0};
        DWORD received = 0;
        ULONGLONG first;
        ULONG index;
        HRESULT status = FilterSendMessage(port, &request, (DWORD)sizeof(request),
                                          &batch, (DWORD)sizeof(batch), &received);
        if (FAILED(status)) {
            return status;
        }
        if (received != sizeof(batch) || batch.Bytes != sizeof(batch) ||
            batch.Version != FORTRESS_WIRE_VERSION || batch.Reserved != 0 ||
            batch.Generation != counters->Generation || batch.LastSequence < previous ||
            batch.LastSequence == MAXULONGLONG || batch.Count > FORTRESS_BATCH_CAPACITY ||
            batch.FirstAvailable != (batch.LastSequence > FORTRESS_RING_CAPACITY
                ? batch.LastSequence - FORTRESS_RING_CAPACITY + 1 : 1)) {
            return E_UNEXPECTED;
        }
        first = max(request.AfterSequence + 1, batch.FirstAvailable);
        if (batch.Count != min(batch.LastSequence + 1 - first, FORTRESS_BATCH_CAPACITY)) {
            return E_UNEXPECTED;
        }
        for (index = 0; index < batch.Count; ++index) {
            const FORTRESS_EVENT *event = &batch.Events[index];
            static const UCHAR emptyId[16] = {0};
            if (event->Sequence != first + index || event->Operation >= FORTRESS_OPERATION_COUNT ||
                (event->RequestorPid == 0) != (event->RequestorCreated100ns == 0) ||
                (event->File.VolumeSerial == 0) !=
                    (memcmp(event->File.FileId, emptyId, sizeof(emptyId)) == 0)) {
                return E_UNEXPECTED;
            }
            if (event->Sequence <= counters->LastSequence) {
                ++observed;
                wprintf(L"sequence=%llu time_100ns=%llu operation=%lu flags=%lu requestor=%llu created_100ns=%llu ",
                        event->Sequence, event->CompletedAt100ns, event->Operation, event->Flags,
                        event->RequestorPid, event->RequestorCreated100ns);
                PrintFileToken(event->File.VolumeSerial, event->File.FileId);
            }
        }
        request.AfterSequence = first + batch.Count - 1;
        previous = batch.LastSequence;
    }
    wprintf(L"generation=%llu last=%llu observed=%llu dropped=%llu evicted=%llu reader_missed=%llu\n",
            counters->Generation, counters->LastSequence, observed, counters->Dropped,
            counters->Evicted, counters->LastSequence - counters->Evicted - observed);
    return S_OK;
}

static int VerifyRootSet(wchar_t **paths, const wchar_t *reportPath)
{
    FILE *report = NULL;
    HANDLE port = NULL;
    static FORTRESS_SCOPE_SET_MESSAGE message;
    FORTRESS_HEADER query = {FORTRESS_WIRE_VERSION, FORTRESS_COUNTERS, sizeof(query)};
    FORTRESS_AUDIT_COUNTERS counters = {0};
    DWORD received = 0;
    ULONG index;
    HRESULT status;
    HRESULT duplicate;
    if (_wfreopen_s(&report, reportPath, L"w", stdout) != 0 || report == NULL) {
        return 2;
    }
    if (!PrintSystemIdentity(report)) {
        return 2;
    }
    message.Header = (FORTRESS_HEADER){FORTRESS_WIRE_VERSION, FORTRESS_SCOPE_SET, sizeof(message)};
    message.Count = 3;
    message.LifetimeSeconds = 20;
    for (index = 0; index < message.Count; ++index) {
        const size_t length = wcslen(paths[index]);
        if (length == 0 || length >= FORTRESS_SCOPE_CHARS) {
            return 2;
        }
        message.Roots[index].PathChars = (USHORT)length;
        message.Roots[index].Flags = index < 2 ? FORTRESS_SCOPE_RECURSIVE : 0;
        memcpy(message.Roots[index].Path, paths[index], length * sizeof(WCHAR));
    }
    status = ConnectAuditPort(&port);
    if (FAILED(status)) {
        wprintf(L"root_set_connect=0x%08lx\n", (ULONG)status);
        return 1;
    }
    status = FilterSendMessage(port, &message, sizeof(message), NULL, 0, &received);
    wprintf(L"root_set=0x%08lx\n", (ULONG)status);
    if (FAILED(status) || received != 0) {
        CloseHandle(port);
        return 1;
    }
    duplicate = FilterSendMessage(port, &message, sizeof(message), NULL, 0, &received);
    wprintf(L"root_set_replay=0x%08lx\n", (ULONG)duplicate);
    wprintf(L"Collecting three roots for 8 seconds\n");
    fflush(stdout);
    Sleep(8000);
    status = FilterSendMessage(port, &query, sizeof(query), &counters, sizeof(counters), &received);
    if (FAILED(status) || SUCCEEDED(duplicate) || received != sizeof(counters) ||
        counters.Version != FORTRESS_WIRE_VERSION || counters.Bytes != sizeof(counters) ||
        counters.AuditOnly != 1 || counters.ScopeValid != 1) {
        CloseHandle(port);
        return 1;
    }
    status = PrintSample(port, &counters);
    CloseHandle(port);
    return FAILED(status) ? 1 : 0;
}

int wmain(int argc, wchar_t **argv)
{
    HANDLE port = NULL;
    FORTRESS_HEADER query = {FORTRESS_WIRE_VERSION, FORTRESS_COUNTERS, sizeof(query)};
    FORTRESS_AUDIT_COUNTERS counters = {0};
    FORTRESS_SCOPE_MESSAGE scope = {0};
    DWORD received = 0;
    HRESULT result;
    size_t length;
    unsigned index;
    DWORD seconds = 30;
    FILE *diagnostics = stderr;
    if (argc == 3 && wcscmp(argv[1], L"--file-id") == 0) {
        return QueryFileToken(argv[2]);
    }
    if (argc == 3 && wcscmp(argv[1], L"--verify-port") == 0) {
        FILE *report = NULL;
        if (_wfreopen_s(&report, argv[2], L"w", stdout) != 0 || report == NULL) {
            fwprintf(stderr, L"Could not open the port verification report\n");
            return 2;
        }
        return PrintSystemIdentity(report) ? VerifyPort() : 2;
    }
    if (argc == 6 && wcscmp(argv[1], L"--verify-root-set") == 0) {
        return VerifyRootSet(&argv[2], argv[5]);
    }
    if (argc == 4) {
        wchar_t *end;
        unsigned long window = wcstoul(argv[3], &end, 10);
        if (argv[3][0] < L'0' || argv[3][0] > L'9' || *end != L'\0' || window < 1 || window > 30) {
            fwprintf(stderr, L"Capture seconds must be in 1..30\n");
            return 2;
        }
        seconds = (DWORD)window;
    }
    if (argc < 2 || argc > 4 || (length = wcslen(argv[1])) >= FORTRESS_SCOPE_CHARS) {
        fwprintf(stderr, L"Usage: FortressAuditProbe.exe NORMALIZED_NT_DIRECTORY [REPORT_FILE [CAPTURE_SECONDS]]\n"
                         L"       FortressAuditProbe.exe --file-id PATH\n"
                         L"       FortressAuditProbe.exe --verify-port REPORT_FILE\n"
                         L"       FortressAuditProbe.exe --verify-root-set ROOT_A ROOT_B NESTED_ROOT REPORT_FILE\n");
        return 2;
    }
    if (argc >= 3) {
        FILE *report = NULL;
        if (_wfreopen_s(&report, argv[2], L"w", stdout) != 0 || report == NULL) {
            fwprintf(stderr, L"Could not open the audit report\n");
            return 2;
        }
        diagnostics = report;
        if (!PrintSystemIdentity(diagnostics)) {
            return 2;
        }
    }
    result = ConnectAuditPort(&port);
    if (FAILED(result)) {
        fwprintf(diagnostics, L"FilterConnectCommunicationPort HRESULT=0x%08lx\n", (ULONG)result);
        return 1;
    }
    scope.Header.Version = FORTRESS_WIRE_VERSION;
    scope.Header.Command = FORTRESS_SCOPE;
    scope.Header.Bytes = sizeof(scope);
    scope.LifetimeSeconds = seconds + 15;
    scope.PathChars = (USHORT)length;
    memcpy(scope.Path, argv[1], length * sizeof(WCHAR));
    result = FilterSendMessage(port, &scope, sizeof(scope), NULL, 0, &received);
    if (SUCCEEDED(result)) {
        wprintf(L"Collecting audit counts for %lu seconds\n", seconds);
        fflush(stdout);
        Sleep(seconds * 1000);
        result = FilterSendMessage(port, &query, sizeof(query), &counters, sizeof(counters), &received);
    }
    if (FAILED(result) || received != sizeof(counters) || counters.Bytes != sizeof(counters) ||
        counters.Version != FORTRESS_WIRE_VERSION || counters.AuditOnly != 1 ||
        counters.ScopeValid != 1 || counters.Generation == 0 ||
        counters.Evicted != (counters.LastSequence > FORTRESS_RING_CAPACITY
            ? counters.LastSequence - FORTRESS_RING_CAPACITY : 0)) {
        CloseHandle(port);
        fwprintf(diagnostics, L"FilterSendMessage or protocol check failed HRESULT=0x%08lx\n", (ULONG)result);
        return 1;
    }
    for (index = 0; index < FORTRESS_OPERATION_COUNT; ++index) {
        wprintf(L"operation=%u completed=%llu\n", index, counters.Completed[index]);
    }
    result = PrintSample(port, &counters);
    CloseHandle(port);
    if (FAILED(result)) {
        fwprintf(diagnostics, L"Sample read failed HRESULT=0x%08lx\n", (ULONG)result);
        return 1;
    }
    return 0;
}
