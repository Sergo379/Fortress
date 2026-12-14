#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <objbase.h>
#include <psapi.h>
#include <tdh.h>
#include <stdio.h>
#include <wchar.h>

/* Real-time only. Keep synthetic fixture indices and short-lived FileObject keys in RAM. */
#define FILES 30
#define KEYS 256
static const GUID fileProvider = {0xedd08927,0x9cc4,0x4e65,{0xb9,0x70,0xc2,0x56,0x0f,0xb5,0xc2,0x89}};
static const wchar_t marker[] = L"\\.fortress-test\\diploma-etw-";
static struct ProbeSession {
    EVENT_TRACE_PROPERTIES properties;
    wchar_t name[80];
} session;
static wchar_t token[53];
static DWORD actorPid;
static FILETIME actorBirth;
static ULONG64 key[KEYS];
static int item[KEYS];
static unsigned masks[FILES];
static unsigned localEvents, unsupportedEvents, wrongActor, unknownPaths, saturated;
static TRACEHANDLE consumer;
static ULONG consumerStatus;

static ULONG Property(PEVENT_RECORD event, const wchar_t *name, void *value, ULONG limit)
{
    PROPERTY_DATA_DESCRIPTOR description = {0};
    ULONG bytes = 0;
    description.PropertyName = (ULONG_PTR)name;
    description.ArrayIndex = ULONG_MAX;
    if (TdhGetPropertySize(event, 0, NULL, 1, &description, &bytes) != ERROR_SUCCESS || bytes > limit || bytes == 0) return 0;
    return TdhGetProperty(event, 0, NULL, 1, &description, bytes, value) == ERROR_SUCCESS ? bytes : 0;
}

static int Index(wchar_t *path)
{
    const wchar_t *start = wcsstr(path, token);
    int result = -1;
    if (start != NULL) {
        const wchar_t *name = wcsrchr(start, L'\\');
        if (name != NULL && swscanf_s(name + 1, L"fixture-%d.bin", &result) == 1 && result >= 0 && result < FILES) return result;
    }
    return -1;
}

static VOID WINAPI Record(PEVENT_RECORD event)
{
    unsigned id = event->EventHeader.EventDescriptor.Id;
    unsigned bit = 0;
    ULONG64 file = 0;
    int index = -1;
    size_t slot;
    wchar_t path[MAX_PATH + 1] = {0};
    if (!IsEqualGUID(&event->EventHeader.ProviderId, &fileProvider)) return;
    if (event->EventHeader.ProcessId != actorPid) { wrongActor++; return; }
    switch (id) {
        case 12: case 16: case 18: case 26: case 27: case 30: break;
        case 14: break;
        default: unsupportedEvents++; return;
    }
    if (id == 12 || id == 26 || id == 27 || id == 30) {
        const wchar_t *field = (id == 26 || id == 27) ? L"FilePath" : L"FileName";
        if (Property(event, field, path, sizeof(path) - sizeof(wchar_t))) index = Index(path);
    }
    (void)Property(event, L"FileObject", &file, sizeof(file));
    for (slot = 0; slot < KEYS && key[slot] != file; slot++) {}
    if (file == 0) slot = KEYS;
    if (index < 0 && slot < KEYS) index = item[slot];
    if (index < 0) { unknownPaths++; return; }
    if (id == 12 && file != 0) {
        if (slot == KEYS) for (slot = 0; slot < KEYS && key[slot] != 0; slot++) {}
        if (slot < KEYS) { key[slot] = file; item[slot] = index; }
        else saturated++;
    }
    if (id == 14 && slot < KEYS) key[slot] = 0;
    if (id == 12 || id == 30) bit = 1;
    if (id == 16) bit = 2;
    if (id == 18 || id == 26) bit = 16;
    if (id == 27) bit = wcsstr(path, L"\\moved\\") != NULL ? 8 : 4;
    if (id == 27 && path[0] == L'\0') bit = 0;
    localEvents++;
    masks[index] |= bit;
}

static DWORD WINAPI Consume(void *unused)
{
    (void)unused;
    consumerStatus = ProcessTrace(&consumer, 1, NULL, NULL);
    return 0;
}

static unsigned Workload(const wchar_t *root)
{
    unsigned complete = 0;
    wchar_t source[MAX_PATH], renamed[MAX_PATH], moved[MAX_PATH];
    for (int index = 0; index < FILES; index++) {
        HANDLE file;
        DWORD count = 0;
        const char bytes[] = "Fortress synthetic test file";
        if (swprintf_s(source, MAX_PATH, L"%ls\\fixture-%02d.bin", root, index) < 0 ||
            swprintf_s(renamed, MAX_PATH, L"%ls\\renamed\\fixture-%02d.bin", root, index) < 0 ||
            swprintf_s(moved, MAX_PATH, L"%ls\\moved\\fixture-%02d.bin", root, index) < 0) break;
        file = CreateFileW(source, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == INVALID_HANDLE_VALUE) break;
        complete++;
        if (WriteFile(file, bytes, sizeof(bytes), &count, NULL) && count == sizeof(bytes)) complete++;
        CloseHandle(file);
        if (!MoveFileW(source, renamed)) break;
        complete++;
        if (!MoveFileW(renamed, moved)) break;
        complete++;
        if (!DeleteFileW(moved)) break;
        complete++;
    }
    return complete;
}

int wmain(int argc, wchar_t **argv)
{
    TRACEHANDLE controller = 0;
    EVENT_TRACE_LOGFILEW trace = {0};
    ENABLE_TRACE_PARAMETERS enable = {0};
    EVENT_FILTER_DESCRIPTOR filter = {0};
    FILETIME exitTime, kernelBefore, userBefore, birthEnd, kernelAfter, userAfter;
    PROCESS_MEMORY_COUNTERS memory = {0};
    HANDLE worker = NULL;
    GUID id;
    wchar_t guid[40], child[MAX_PATH], full[MAX_PATH];
    unsigned completed = 0, categories[5] = {0};
    ULONG stopStatus;
    int code = 1;
    ULONGLONG started;
    const wchar_t *segment;
    if (argc != 2 || wcslen(argv[1]) >= MAX_PATH - 30 ||
        !GetFullPathNameW(argv[1], _countof(full), full, NULL) || wcscmp(full,argv[1]) != 0 ||
        (segment = wcsstr(argv[1], marker)) == NULL ||
        wcslen(segment + wcslen(marker)) != 32 ||
        wcsspn(segment + wcslen(marker), L"0123456789abcdef") != 32 ||
        GetFileAttributesW(argv[1]) != FILE_ATTRIBUTE_DIRECTORY) return 2;
    if (wcscpy_s(token, _countof(token), segment + wcslen(L"\\.fortress-test")) != 0) return 2;
    if (swprintf_s(child, MAX_PATH, L"%ls\\renamed", argv[1]) < 0 || !CreateDirectoryW(child, NULL) ||
        swprintf_s(child, MAX_PATH, L"%ls\\moved", argv[1]) < 0 || !CreateDirectoryW(child, NULL)) return 2;
    if (FAILED(CoCreateGuid(&id)) || StringFromGUID2(&id, guid, _countof(guid)) == 0) return 2;
    if (swprintf_s(session.name, _countof(session.name), L"FortressDiploma-%ls", guid) < 0) return 2;
    session.properties.Wnode.BufferSize = sizeof(session);
    session.properties.Wnode.Guid = id;
    session.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    session.properties.Wnode.ClientContext = 1;
    session.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    session.properties.BufferSize = 64;
    session.properties.MinimumBuffers = 4;
    session.properties.MaximumBuffers = 16;
    session.properties.FlushTimer = 1;
    session.properties.LoggerNameOffset = FIELD_OFFSET(struct ProbeSession, name);
    actorPid = GetCurrentProcessId();
    if (!GetProcessTimes(GetCurrentProcess(), &actorBirth, &exitTime, &kernelBefore, &userBefore)) return 2;
    DWORD status = StartTraceW(&controller, session.name, &session.properties);
    printf("start=%lu\n",status);
    if (status != ERROR_SUCCESS) return 3;
    enable.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    enable.EnableFilterDesc = &filter;
    enable.FilterDescCount = 1;
    filter.Ptr = (ULONG_PTR)&actorPid;
    filter.Size = sizeof(actorPid);
    filter.Type = EVENT_FILTER_TYPE_PID;
    status = EnableTraceEx2(controller, &fileProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_VERBOSE, 0x1ef0, 0, 3000, &enable);
    printf("provider=%lu\n", status);
    if (status == ERROR_SUCCESS) {
        trace.LoggerName = session.name;
        trace.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        trace.EventRecordCallback = Record;
        consumer = OpenTraceW(&trace);
        if (consumer != INVALID_PROCESSTRACE_HANDLE) worker = CreateThread(NULL, 0, Consume, NULL, 0, NULL);
    }
    started = GetTickCount64();
    if (worker != NULL) {
        Sleep(1250);
        completed = Workload(argv[1]);
        Sleep(1250);
    }
    stopStatus = ControlTraceW(controller, NULL, &session.properties, EVENT_TRACE_CONTROL_STOP);
    if (worker != NULL) {
        if (WaitForSingleObject(worker, 5000) != WAIT_OBJECT_0) {
            CloseTrace(consumer);
            if (WaitForSingleObject(worker, 3000) != WAIT_OBJECT_0) return 4;
        } else CloseTrace(consumer);
        CloseHandle(worker);
        if (completed == FILES * 5 && stopStatus == ERROR_SUCCESS && consumerStatus == ERROR_SUCCESS) code = 0;
    } else if (status == ERROR_SUCCESS && consumer != INVALID_PROCESSTRACE_HANDLE) CloseTrace(consumer);
    for (int file = 0; file < FILES; file++) for (int bit = 0; bit < 5; bit++) if (masks[file] & (1U << bit)) categories[bit]++;
    memory.cb = sizeof(memory);
    GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory));
    if (!GetProcessTimes(GetCurrentProcess(), &birthEnd, &exitTime, &kernelAfter, &userAfter)) return 2;
    ULARGE_INTEGER a, b, c, d;
    a.LowPart=kernelBefore.dwLowDateTime; a.HighPart=kernelBefore.dwHighDateTime;
    b.LowPart=userBefore.dwLowDateTime; b.HighPart=userBefore.dwHighDateTime;
    c.LowPart=kernelAfter.dwLowDateTime; c.HighPart=kernelAfter.dwHighDateTime;
    d.LowPart=userAfter.dwLowDateTime; d.HighPart=userAfter.dwHighDateTime;
    printf("stop=%lu consumer=%lu actor_stable=%d operations=%u scope_records=%u out_of_actor=%u unresolved=%u ignored_types=%u key_limit=%u\n",
        stopStatus, consumerStatus, CompareFileTime(&actorBirth,&birthEnd) == 0, completed, localEvents, wrongActor, unknownPaths, unsupportedEvents, saturated);
    printf("create=%u write=%u rename=%u move=%u delete=%u expected_each=%u\n",categories[0],categories[1],categories[2],categories[3],categories[4],FILES);
    printf("events_lost=%lu realtime_buffers_lost=%lu buffers=%lu wall_ms=%llu cpu_ms=%.2f working_set=%zu peak_working_set=%zu\n",
        session.properties.EventsLost,session.properties.RealTimeBuffersLost,session.properties.NumberOfBuffers,
        GetTickCount64()-started,(c.QuadPart+d.QuadPart-a.QuadPart-b.QuadPart)/10000.0,memory.WorkingSetSize,memory.PeakWorkingSetSize);
    return code;
}
