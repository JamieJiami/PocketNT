// Windows comparison: only this process's randomly named test ALPC ports and primary user are used.
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
struct Message { USHORT data, length, type, offset; HANDLE pid, tid; ULONG id; ULONG_PTR view; };
struct PortAttrs {
    ULONG flags;
    SECURITY_QUALITY_OF_SERVICE qos;
    SIZE_T max_message, limits[5];
    ULONG dup_types;
};
extern "C" {
NTSTATUS NTAPI NtAlpcCreatePort(HANDLE*, OBJECT_ATTRIBUTES*, PortAttrs*);
NTSTATUS NTAPI NtAlpcConnectPort(HANDLE*, UNICODE_STRING*, void*, PortAttrs*, ULONG, PSID, Message*, SIZE_T*, void*, void*, LARGE_INTEGER*);
NTSTATUS NTAPI NtAlpcAcceptConnectPort(HANDLE*, HANDLE, ULONG, void*, PortAttrs*, void*, Message*, void*, BOOLEAN);
NTSTATUS NTAPI NtAlpcSendWaitReceivePort(HANDLE, ULONG, Message*, void*, void*, SIZE_T*, void*, LARGE_INTEGER*);
NTSTATUS NTAPI NtAlpcQueryInformation(HANDLE, ULONG, void*, ULONG, ULONG*);
NTSTATUS NTAPI NtAlpcDisconnectPort(HANDLE, ULONG);
}
static void line(const char* text) {
    DWORD n;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    WriteFile(h, text, lstrlenA(text), &n, nullptr);
    WriteFile(h, "\r\n", 2, &n, nullptr);
}
static void check(bool ok, const char* step) {
    if (!ok) { line(step); ExitProcess(1); }
}
static HANDLE client;
static UNICODE_STRING name;
static PortAttrs attrs;
static LARGE_INTEGER timeout() { LARGE_INTEGER t; t.QuadPart = -50000000; return t; }
static DWORD WINAPI connect_client(void*) {
    Message m{}; m.length = sizeof(m);
    SIZE_T bytes = sizeof(m);
    LARGE_INTEGER t = timeout();
    return NtAlpcConnectPort(&client, &name, nullptr, &attrs, 0x20000, nullptr, &m, &bytes, nullptr, nullptr, &t);
}
static bool match(HANDLE p, void* sid, ULONG bytes, DWORD expected) {
    ULONG result = 0x77777777;
    return (DWORD)NtAlpcQueryInformation(p, 3, sid, bytes, &result) == expected && result == 0;
}
static void run(HANDLE listener, PSID self, PSID wrong, PSID group, PSID service, bool close_client) {
    client = nullptr;
    HANDLE thread = CreateThread(nullptr, 0, connect_client, nullptr, 0, nullptr);
    check(thread != nullptr, "FAIL client thread");
    alignas(void*) BYTE message[256]{};
    SIZE_T room = sizeof(message);
    LARGE_INTEGER t = timeout();
    check(NtAlpcSendWaitReceivePort(listener, 0, nullptr, nullptr, message, &room, nullptr, &t) == 0, "FAIL receive");
    check((reinterpret_cast<Message*>(message)->type & 0xfff) == 10, "FAIL receive type");
    HANDLE server;
    check(NtAlpcAcceptConnectPort(&server, listener, 0, nullptr, &attrs, nullptr, (Message*)message, nullptr, TRUE) == 0,
          "FAIL accept");
    DWORD code;
    check(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(thread, &code) && code == 0, "FAIL connect");
    CloseHandle(thread);
    HANDLE targets[] = {listener, client, server};
    for (HANDLE h : targets) {
        const DWORD masks[] = {0, 1, READ_CONTROL};
        for (DWORD rights : masks) {
            HANDLE copy;
            check(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &copy, rights, FALSE, 0),
                  "FAIL restricted duplicate");
            ULONG returned = 0x77777777;
            const DWORD status = NtAlpcQueryInformation(copy, 3, self, GetLengthSid(self), &returned);
            check(rights == READ_CONTROL ? status == 0 && returned == 0 :
                  status == 0xc0000022 && returned == 0x77777777, "FAIL READ_CONTROL required");
            CloseHandle(copy);
        }
        check(match(h, self, GetLengthSid(self), 0), "FAIL primary user");
        check(match(h, self, 0, 0), "FAIL self-describing SID");
        check(match(h, wrong, GetLengthSid(wrong), 0xc00002a0), "FAIL different primary user");
        check(match(h, group, GetLengthSid(group), 0xc00002a0), "FAIL group is not a primary user");
        check(match(h, service, GetLengthSid(service), 0xc00002a0), "FAIL service is not an alias");
        alignas(ULONG) BYTE bad[] = {2,1,0,0,0,0,0,5,18,0,0,0};
        check(match(h, bad, sizeof(bad), 0xc0000078), "FAIL SID revision");
    }
    check(NtAlpcDisconnectPort(client, 0) == 0, "FAIL disconnect");
    check(match(client, self, GetLengthSid(self), 0) && match(server, self, GetLengthSid(self), 0),
          "FAIL both handles still open");
    HANDLE gone = close_client ? client : server, left = close_client ? server : client;
    CloseHandle(gone);
    check(match(left, self, GetLengthSid(self), 0xc0000037), "FAIL last peer handle closed");
    check(match(listener, self, GetLengthSid(self), 0), "FAIL listener survives");
    CloseHandle(left);
}
int main() {
    HANDLE token;
    alignas(void*) BYTE user[256]; DWORD got;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
          GetTokenInformation(token, TokenUser, user, sizeof(user), &got), "FAIL primary token");
    PSID self = ((TOKEN_USER*)user)->User.Sid;
    CloseHandle(token);
    alignas(ULONG) BYTE system[SECURITY_MAX_SID_SIZE], network[SECURITY_MAX_SID_SIZE], everyone[SECURITY_MAX_SID_SIZE], local[SECURITY_MAX_SID_SIZE];
    DWORD a=sizeof(system), b=sizeof(network), c=sizeof(everyone), d=sizeof(local);
    check(CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &a) && CreateWellKnownSid(WinNetworkServiceSid, nullptr, network, &b) &&
          CreateWellKnownSid(WinWorldSid, nullptr, everyone, &c) && CreateWellKnownSid(WinLocalServiceSid, nullptr, local, &d), "FAIL test SIDs");
    attrs.qos.Length=sizeof(attrs.qos); attrs.qos.ImpersonationLevel=SecurityImpersonation; attrs.max_message=256;
    PSID wrong = EqualSid(self, system) ? network : system;
    PSID service = EqualSid(self, local) ? network : local;
    for (int i = 0; i < 2; ++i) {
        // Each case owns a listener: closing a client can leave an asynchronous LPC_PORT_CLOSED notification.
        WCHAR path[96];
        wsprintfW(path, L"\\RPC Control\\pnt-peer-sid-%lu-%lu-%d", GetCurrentProcessId(), GetTickCount(), i);
        RtlInitUnicodeString(&name, path);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa,&name,0,nullptr,nullptr);
        HANDLE listener;
        check(NtAlpcCreatePort(&listener, &oa, &attrs) == 0, "FAIL listener");
        run(listener, self, wrong, everyone, service, i == 0);
        CloseHandle(listener);
    }
    line("PASS ALPC primary SID, mismatch, disconnect and peer close");
    return 0;
}
