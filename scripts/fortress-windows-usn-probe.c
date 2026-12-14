#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <wchar.h>

/* One synchronous probe owns this fixed buffer. Only the two synthetic IDs are counted. */
static union { ULONGLONG alignment; BYTE bytes[64 * 1024]; } output;

static BOOL Query(HANDLE volume, USN_JOURNAL_DATA_V0 *journal)
{
    DWORD count = 0;
    return DeviceIoControl(volume, FSCTL_QUERY_USN_JOURNAL, NULL, 0, journal,
        sizeof(*journal), &count, NULL) && count == sizeof(*journal);
}

static BOOL InRange(USN_JOURNAL_DATA_V0 *journal, ULONGLONG id, USN cursor)
{
    return journal->UsnJournalID == id && cursor >= journal->FirstUsn &&
        cursor >= journal->LowestValidUsn && cursor <= journal->NextUsn;
}

static HANDLE NewFile(const wchar_t *path)
{
    return CreateFileW(path, GENERIC_WRITE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
}

static BOOL WriteFileIdentity(HANDLE file, ULONGLONG *identity)
{
    BY_HANDLE_FILE_INFORMATION attributes;
    DWORD count;
    if (!GetFileInformationByHandle(file, &attributes) || !WriteFile(file, "USN probe", 9, &count, NULL) || count != 9) return FALSE;
    *identity = ((ULONGLONG)attributes.nFileIndexHigh << 32) | attributes.nFileIndexLow;
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    const wchar_t marker[] = L"\\.fortress-test\\diploma-usn-";
    wchar_t volumeName[] = L"\\\\.\\C:";
    wchar_t first[MAX_PATH], renamed[MAX_PATH], second[MAX_PATH], full[MAX_PATH];
    const wchar_t *segment;
    HANDLE volume, file;
    DWORD count, controlStatus = ERROR_SUCCESS;
    ULONGLONG deletedId = 0, createdId = 0;
    USN_JOURNAL_DATA_V0 before, after;
    READ_USN_JOURNAL_DATA_V1 read = {0};
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    unsigned pages = 0, matching = 0, firstReasons = 0, secondReasons = 0;
    if (argc != 2 || wcslen(argv[1]) >= MAX_PATH - 21 || argv[1][1] != L':' ||
        !GetFullPathNameW(argv[1], _countof(full), full, NULL) || wcscmp(full,argv[1]) != 0 ||
        (segment = wcsstr(argv[1], marker)) == NULL || wcslen(segment + wcslen(marker)) != 32 ||
        wcsspn(segment + wcslen(marker), L"0123456789abcdef") != 32 || GetFileAttributesW(argv[1]) != FILE_ATTRIBUTE_DIRECTORY) return 2;
    volumeName[4] = argv[1][0];
    volume = CreateFileW(volumeName, GENERIC_READ, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (volume == INVALID_HANDLE_VALUE) {
        printf("read_access=%lu\n",GetLastError());
        volume = CreateFileW(volumeName, 0, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (volume == INVALID_HANDLE_VALUE) { printf("volume_access=%lu\n",GetLastError()); return 3; }
    if (!Query(volume, &before)) { printf("query=%lu\n",GetLastError()); CloseHandle(volume); return 3; }
    printf("query=0 checkpoint_in_range=%d\n",InRange(&before,before.UsnJournalID,before.NextUsn));
    if (swprintf_s(first, MAX_PATH, L"%ls\\initial.txt", argv[1]) < 0 ||
        swprintf_s(renamed, MAX_PATH, L"%ls\\renamed.txt", argv[1]) < 0 ||
        swprintf_s(second, MAX_PATH, L"%ls\\offline.txt", argv[1]) < 0) { CloseHandle(volume); return 2; }
    file = NewFile(first);
    const BOOL firstWritten = file != INVALID_HANDLE_VALUE && WriteFileIdentity(file, &deletedId);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (!firstWritten || !MoveFileW(first,renamed) || !DeleteFileW(renamed)) { CloseHandle(volume); return 2; }
    file = NewFile(second);
    const BOOL secondWritten = file != INVALID_HANDLE_VALUE && WriteFileIdentity(file, &createdId);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (!secondWritten || !Query(volume, &after)) { CloseHandle(volume); return 2; }
    printf("journal_id_same=%d start_cursor_valid=%d stale_rejected=%d wrong_id_rejected=%d\n",
        before.UsnJournalID == after.UsnJournalID, InRange(&after,before.UsnJournalID,before.NextUsn),
        !InRange(&after,after.UsnJournalID,after.FirstUsn - 1), !InRange(&after,after.UsnJournalID ^ 1U,after.NextUsn));
    if (!InRange(&after,before.UsnJournalID,before.NextUsn)) { CloseHandle(volume); return 4; }
    read.StartUsn = before.NextUsn;
    read.ReasonMask = USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME |
        USN_REASON_RENAME_NEW_NAME | USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_CLOSE;
    read.UsnJournalID = before.UsnJournalID;
    read.MinMajorVersion = read.MaxMajorVersion = 2;
    while (read.StartUsn < after.NextUsn && pages < 32) {
        if (!DeviceIoControl(volume,FSCTL_READ_USN_JOURNAL,&read,sizeof(read),output.bytes,sizeof(output.bytes),&count,NULL)) {
            controlStatus = GetLastError();
            break;
        }
        pages++;
        if (count < sizeof(USN)) { controlStatus = ERROR_INVALID_DATA; break; }
        USN resume;
        memcpy(&resume, output.bytes, sizeof(resume));
        DWORD offset = sizeof(USN);
        while (count - offset >= offsetof(USN_RECORD_V2, FileName)) {
            USN_RECORD_V2 entry;
            memcpy(&entry, output.bytes + offset, offsetof(USN_RECORD_V2, FileName));
            if (entry.RecordLength < offsetof(USN_RECORD_V2, FileName) || entry.RecordLength > count - offset || entry.MajorVersion != 2) {
                controlStatus = ERROR_INVALID_DATA;
                break;
            }
            if (entry.Usn < after.NextUsn) {
                if (entry.FileReferenceNumber == deletedId) { firstReasons |= entry.Reason; matching++; }
                else if (entry.FileReferenceNumber == createdId) { secondReasons |= entry.Reason; matching++; }
            }
            offset += entry.RecordLength;
        }
        if (controlStatus != ERROR_SUCCESS || resume <= read.StartUsn) break;
        read.StartUsn = resume;
    }
    CloseHandle(volume);
    printf("read=%lu pages=%u scoped_records=%u distinct_ids=%d first_reasons=0x%08x offline_reasons=0x%08x cursor_reached=%d\n",
        controlStatus, pages, matching, deletedId != createdId, firstReasons, secondReasons, read.StartUsn >= after.NextUsn);
    const unsigned expected = USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;
    return controlStatus == ERROR_SUCCESS && read.StartUsn >= after.NextUsn && (firstReasons & expected) == expected &&
        (secondReasons & USN_REASON_FILE_CREATE) && deletedId != createdId ? 0 : 4;
}
