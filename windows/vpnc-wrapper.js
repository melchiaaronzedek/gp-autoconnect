// Runs the real vpnc-script (routes, IP, DNS) with a complete environment.
// libopenconnect loaded inside python.exe hands its script an environment without
// ComSpec/SystemRoot/PATH, so the script can't start cmd.exe, netsh or route.
// install.ps1 replaces @@SCRIPT@@ and @@LOG@@ when it copies this file.
var REAL = "@@SCRIPT@@";
var LOG = "@@LOG@@";

var sh = WScript.CreateObject("WScript.Shell");
var env = sh.Environment("Process");
var fso = WScript.CreateObject("Scripting.FileSystemObject");
var win = fso.GetSpecialFolder(0).Path;     // C:\Windows
var sys32 = fso.GetSpecialFolder(1).Path;   // C:\Windows\System32

if (!env.Item("SystemRoot")) env.Item("SystemRoot") = win;
if (!env.Item("windir")) env.Item("windir") = win;
if (!env.Item("ComSpec")) env.Item("ComSpec") = sys32 + "\\cmd.exe";
env.Item("PATH") = sys32 + ";" + win + ";" + sys32 + "\\Wbem;" + sys32 + "\\WindowsPowerShell\\v1.0;" + env.Item("PATH");

var ex = sh.Exec(sys32 + "\\cscript.exe //nologo \"" + REAL + "\"");
ex.StdIn.Close();
var out = ex.StdOut.ReadAll() + ex.StdErr.ReadAll();
while (ex.Status == 0) WScript.Sleep(50);

try {
    var f = fso.OpenTextFile(LOG, 8, true);
    var lines = out.replace(/\r/g, "").split("\n");
    for (var i = 0; i < lines.length; i++)
        if (lines[i]) f.WriteLine("vpnc-script[" + env.Item("reason") + "]: " + lines[i]);
    if (ex.ExitCode != 0) f.WriteLine("vpnc-script[" + env.Item("reason") + "]: exit code " + ex.ExitCode);
    f.Close();
} catch (e) { }
WScript.Quit(ex.ExitCode);
