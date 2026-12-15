// Launch a process at medium integrity level from a high-integrity parent:
// duplicate the current token, drop the integrity label, CreateProcessAsUser.
using System;
using System.Runtime.InteropServices;
using System.Diagnostics;

public class DropToken {
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attrs, int imp, int type, out IntPtr dup);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool SetTokenInformation(IntPtr token, int cls, ref TOKEN_MANDATORY_LABEL info, int len);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
    [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
    [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr sid, int n);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool CreateProcessAsUser(IntPtr token, string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] struct SID_AND_ATTRIBUTES { public IntPtr Sid; public int Attributes; }
    [StructLayout(LayoutKind.Sequential)] struct TOKEN_MANDATORY_LABEL { public SID_AND_ATTRIBUTES Label; }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFO { public int cb; public string r1, r2, r3; public int x, y, cx, cy, xf, yf, xw, yh; public int flags, show; public int r4, r5; public IntPtr h1, h2, h3; }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int pid, tid; }

    public static int Main(string[] args) {
        if (args.Length < 1) { Console.Error.WriteLine("usage: droptoken <exe>"); return 2; }
        const uint TOKEN_DUPLICATE = 0x2, TOKEN_QUERY = 0x8, TOKEN_ADJUST_DEFAULT = 0x80, TOKEN_ASSIGN_PRIMARY = 0x1;
        IntPtr token;
        if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY, out token)) {
            Console.Error.WriteLine("OpenProcessToken failed " + Marshal.GetLastWin32Error()); return 1;
        }
        IntPtr dup;
        // SecurityImpersonation=2, TokenPrimary=1
        if (!DuplicateTokenEx(token, 0x1F0FFF, IntPtr.Zero, 2, 1, out dup)) {
            Console.Error.WriteLine("DuplicateTokenEx failed " + Marshal.GetLastWin32Error()); return 1;
        }
        IntPtr sid;
        // S-1-16-8192 = medium mandatory level
        if (!ConvertStringSidToSid("S-1-16-8192", out sid)) {
            Console.Error.WriteLine("ConvertStringSidToSid failed " + Marshal.GetLastWin32Error()); return 1;
        }
        TOKEN_MANDATORY_LABEL label = new TOKEN_MANDATORY_LABEL();
        label.Label.Sid = sid;
        label.Label.Attributes = 0x20; // SE_GROUP_INTEGRITY
        // TokenIntegrityLevel = 25
        if (!SetTokenInformation(dup, 25, ref label, Marshal.SizeOf(label) + Marshal.SizeOf(IntPtr.Zero))) {
            Console.Error.WriteLine("SetTokenInformation failed " + Marshal.GetLastWin32Error()); return 1;
        }
        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(si);
        PROCESS_INFORMATION pi;
        string cmdline = "\"" + args[0] + "\"" + (args.Length > 1 ? " " + string.Join(" ", args, 1, args.Length - 1) : "");
        if (!CreateProcessAsUser(dup, null, cmdline, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, null, ref si, out pi)) {
            Console.Error.WriteLine("CreateProcessAsUser failed " + Marshal.GetLastWin32Error()); return 1;
        }
        Console.WriteLine("launched pid " + pi.pid + " at medium integrity");
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        return 0;
    }
}
