#requires -version 5.1
<#
  Onyx Strings Analyzer  -  Created by 0 v1shal
  Read-only scan of javaw.exe / java.exe memory (optionally dwm.exe) for known cheat strings.

  -Dwm              also scan dwm.exe for autoclicker strings without asking
  -MappedImageOnly  only Image + Mapped memory (same as the manual Process Hacker steps)
  -KeywordFile      extra keywords, one per line (flagged MEDIUM)
#>
param([switch]$Dwm, [switch]$MappedImageOnly, [string]$KeywordFile)

$Engine = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

public class Finding
{
    public string Keyword, Level, Region;
    public int Count;
    public List<string> Samples = new List<string>();
}

// Aho-Corasick: every keyword is searched in one pass, case-insensitive, ASCII and UTF-16LE.
public class Matcher
{
    List<int[]> next = new List<int[]>();
    List<List<int>> output = new List<List<int>>();
    List<string> words = new List<string>(), levels = new List<string>();
    List<bool> whole = new List<bool>();
    public Dictionary<int, Finding> Hits = new Dictionary<int, Finding>();
    static Regex Secret = new Regex(@"eyJ[\w\-\.]+|[A-Za-z0-9_\-\.]{40,}");

    public Matcher() { NewNode(); }
    int NewNode() { int[] t = new int[256]; for (int i = 0; i < 256; i++) t[i] = -1; next.Add(t); output.Add(new List<int>()); return next.Count - 1; }
    static byte Low(byte c) { return (c >= 65 && c <= 90) ? (byte)(c + 32) : c; }
    static bool Letter(byte c) { c = Low(c); return c >= 97 && c <= 122; }

    public void Add(string word, string level, bool wholeWord)
    {
        int n = 0;
        foreach (byte raw in Encoding.ASCII.GetBytes(word))
        {
            byte c = Low(raw);
            if (next[n][c] < 0) { int created = NewNode(); next[n][c] = created; }
            n = next[n][c];
        }
        output[n].Add(words.Count);
        words.Add(word); levels.Add(level); whole.Add(wholeWord);
    }

    public void Build()
    {
        int[] fail = new int[next.Count];
        Queue<int> q = new Queue<int>();
        for (int c = 0; c < 256; c++) { if (next[0][c] < 0) next[0][c] = 0; else q.Enqueue(next[0][c]); }
        while (q.Count > 0)
        {
            int n = q.Dequeue();
            output[n].AddRange(output[fail[n]]);
            for (int c = 0; c < 256; c++)
            {
                int m = next[n][c];
                if (m < 0) next[n][c] = next[fail[n]][c];
                else { fail[m] = next[fail[n]][c]; q.Enqueue(m); }
            }
        }
    }

    // carry = bytes repeated from the previous chunk; more = another chunk follows
    public void Scan(byte[] b, int len, int carry, bool more, string region)
    {
        int s = 0;
        int[] w = new int[2];
        for (int i = 0; i < len; i++)
        {
            byte c = Low(b[i]);
            s = next[s][c];
            if (output[s].Count > 0 && !(carry > 0 && i < carry - 1) && !(more && i >= len - 1))
                foreach (int k in output[s]) Record(b, len, i, k, 1, region);

            if (i + 1 >= len) continue;
            int p = i & 1;
            if (b[i + 1] != 0) { w[p] = 0; continue; }
            w[p] = next[w[p]][c];
            if (output[w[p]].Count > 0 && !(carry > 0 && i < carry - 2) && !(more && i >= len - 2))
                foreach (int k in output[w[p]]) Record(b, len, i, k, 2, region);
        }
    }

    void Record(byte[] b, int len, int end, int k, int step, string region)
    {
        int start = end - (words[k].Length - 1) * step;
        if (start < 0) return;
        if (whole[k])
        {
            if (start - step >= 0 && Letter(b[start - step]) && (step == 1 || b[start - 1] == 0)) return;
            if (end + step < len && Letter(b[end + step]) && (step == 1 || (end + 3 < len && b[end + 3] == 0))) return;
        }
        Finding f;
        if (!Hits.TryGetValue(k, out f)) { f = new Finding(); f.Keyword = words[k]; f.Level = levels[k]; f.Region = region; Hits[k] = f; }
        f.Count++;
        if (f.Samples.Count >= 3) return;

        StringBuilder sb = new StringBuilder();
        int from = start;
        while (from - step >= 0 && start - from < 40 * step && Printable(b, from - step, step, len)) from -= step;
        for (int i = from; i < len && sb.Length < 100 && Printable(b, i, step, len); i += step) sb.Append((char)b[i]);
        string text = Secret.Replace(sb.ToString(), "[redacted]");
        if (!f.Samples.Contains(text)) f.Samples.Add(text);
    }

    static bool Printable(byte[] b, int i, int step, int len)
    {
        if (b[i] < 32 || b[i] > 126) return false;
        return step == 1 || (i + 1 < len && b[i + 1] == 0);
    }
}

public static class Memory
{
    [StructLayout(LayoutKind.Sequential)]
    struct MBI
    {
        public IntPtr BaseAddress, AllocationBase;
        public uint AllocationProtect, Align1;
        public IntPtr RegionSize;
        public uint State, Protect, Type, Align2;
    }
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI info, IntPtr len);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int RtlAdjustPrivilege(int priv, bool enable, bool thread, out bool previous);

    public static long Scanned, Failed;
    public static void EnableDebug() { bool p; RtlAdjustPrivilege(20, true, false, out p); }

    public static bool Scan(int pid, Matcher m, bool mappedImageOnly, Action<long> progress)
    {
        Scanned = 0; Failed = 0;
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) return false;
        try
        {
            const int Chunk = 4 * 1024 * 1024, Overlap = 512;
            byte[] buf = new byte[Chunk + Overlap];
            long addr = 0, reported = 0;
            MBI r;
            while (VirtualQueryEx(h, (IntPtr)addr, out r, (IntPtr)Marshal.SizeOf(typeof(MBI))) != IntPtr.Zero)
            {
                long start = r.BaseAddress.ToInt64(), size = r.RegionSize.ToInt64();
                bool readable = r.State == 0x1000 && (r.Protect & 0x101) == 0;   // committed, not guard / no-access
                if (readable && !(mappedImageOnly && r.Type == 0x20000))
                {
                    string kind = r.Type == 0x1000000 ? "Image" : (r.Type == 0x40000 ? "Mapped" : "Private");
                    int carry = 0;
                    for (long off = 0; off < size; off += Chunk)
                    {
                        int want = (int)Math.Min(Chunk, size - off);
                        byte[] part = new byte[want];
                        IntPtr got;
                        if (!ReadProcessMemory(h, (IntPtr)(start + off), part, (IntPtr)want, out got)) { Failed += want; carry = 0; continue; }
                        Buffer.BlockCopy(part, 0, buf, carry, want);
                        int len = carry + want;
                        m.Scan(buf, len, carry, off + want < size, kind);
                        Scanned += want;
                        carry = Math.Min(Overlap, len);
                        Buffer.BlockCopy(buf, len - carry, buf, 0, carry);
                        if (Scanned - reported > 64L * 1024 * 1024) { reported = Scanned; progress(Scanned); }
                    }
                }
                long nextAddr = start + size;
                if (nextAddr <= addr) break;
                addr = nextAddr;
            }
            return true;
        }
        finally { CloseHandle(h); }
    }
}
'@
if (-not ('Matcher' -as [type])) { Add-Type -TypeDefinition $Engine -ErrorAction Stop }

# ---------------- keywords ----------------
# HIGH = client names / cheat packages, MEDIUM = cheat module names, LOW = common words (check by hand)
$High = @'
liquidbounce,net.ccbluex,net/ccbluex,meteorclient,meteor-client,meteordevelopment,wurstclient,net.wurstclient,net/wurstclient,
vapeclient,vapelite,vape.gg,vape v4,riseclient,rise.today,intent.store,IntentClient,novoline,cc/novoline,novaclient,api.novaclient.lol,
rusherhack,me/zeroeightsix/kami,com/alan/clients,wtf/moonlight,club/maxstats,today/opai,xyz/greaj,xyz.greaj,org/chainlibs,org.chainlibs,
doomsdayclient,doomsday.jar,dqrkis,prestigeclient,dev.krypton,dev/krypton,skid.krypton,skid/krypton,dev.virel,dev.gambleclient,
catlean,ArgonClient,AsteriaClient,GypsyClient,XenonClient,VirginClient,pandaware,novoware,impactclient,futureClient,
WalksyOptimizer,WalskyOptimizer,WalksyCrystalOptimizerMod,phantom-refmap.json,cheat-refmap.json
'@
$Medium = @'
killaura,kill aura,crystalaura,anchoraura,bedaura,clickaura,multiaura,aimbot,aimassist,aim assist,silentaim,silent aim,
triggerbot,trigger bot,autoclicker,auto clicker,JitterClick,ButterflyClick,DoubleClicker,
AutoCrystal,auto crystal,AutoHitCrystal,AutoAnchor,DoubleAnchor,SafeAnchor,anchor macro,AutoTotem,auto totem,InventoryTotem,
HoverTotem,LegitTotem,AutoPot,AutoArmor,AutoDoubleHand,ShieldBreaker,ShieldDisabler,MaceSwap,AutoMace,StunSlam,AutoBreach,
AxeSpam,SelfDestruct,PingSpoof,FakeLag,PackSpoof,AntiKB,Antiknockback,NoKnockback,GrimBypass,GrimDisabler,VulcanBypass,
MatrixBypass,AACBypass,VerusDisabler,WatchdogBypass,ChestStealer,BaseFinder,StashFinder,PlayerESP,StorageESP,ChestESP,
XRayHack,HitboxExpand,ReachHack,BowAimbot,ScaffoldWalk,PacketFly,BoatFly,FlyHack,SpeedHack,TargetStrafe,JNativeHook,
TokenLogger,TokenGrabber,SessionStealer
'@
$Low = 'vape,wurst,konas,astolfo,aristois,exhibition,gypsy,xenon,asteria,prestige,Nuker,WTap,BHop,NoSlow,NoFall,Freecam,Criticals'
$DwmWords = 'autoclicker,auto clicker,opautoclicker,gsautoclicker,JitterClick,ButterflyClick,DoubleClicker,clicker.exe,autohotkey'

function Split-List($t) { @($t -split '[,\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -ge 4 }) }

function New-Matcher([hashtable[]]$Sets) {
    $m = New-Object Matcher
    $seen = @{}
    foreach ($set in $Sets) {
        foreach ($w in $set.Words) {
            if ($seen.ContainsKey($w)) { continue }
            $seen[$w] = $true
            # short and common words must stand alone ("vape" must not match "vaporize")
            $m.Add($w, $set.Level, ($set.Level -eq 'LOW' -or $w.Length -le 5))
        }
    }
    $m.Build()
    return $m
}

$extra = @()
if ($KeywordFile) { $extra = @(Get-Content -LiteralPath $KeywordFile -ErrorAction Stop | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -ge 4 }) }
$javaSets = @(
    @{ Level = 'HIGH';   Words = Split-List $High },
    @{ Level = 'MEDIUM'; Words = @(Split-List $Medium) + $extra },
    @{ Level = 'LOW';    Words = Split-List $Low }
)

# ---------------- run ----------------
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
Clear-Host
Write-Host @'
   ____  _   ___     ____  __
  / __ \| \ | \ \   / /\ \/ /
 | |  | |  \| |\ \_/ /  \  /
 | |__| | |\  | \   /   /  \
  \____/|_| \_|  |_|   /_/\_\
     S T R I N G S   A N A L Y Z E R
'@ -ForegroundColor Cyan
Write-Host "  Created by 0 v1shal`n" -ForegroundColor White

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not [Environment]::Is64BitProcess) { Write-Host "  Run this in 64-bit PowerShell." -ForegroundColor Red; Read-Host "  Press Enter to exit"; return }
if (-not $admin) { Write-Host "  Not running as Administrator: results may be incomplete and dwm.exe cannot be read.`n" -ForegroundColor Yellow }
try { [Memory]::EnableDebug() } catch { }

$report = New-Object System.Collections.Generic.List[string]
$report.Add("Onyx Strings Analyzer - Created by 0 v1shal - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$script:totals = @{ HIGH = 0; MEDIUM = 0; LOW = 0 }
$script:scannedCount = 0
$script:incomplete = $false

function Out-Line([string]$Text, [ConsoleColor]$Color = 'Gray') { Write-Host $Text -ForegroundColor $Color; $report.Add($Text) }

function Invoke-Target($Proc, [hashtable[]]$Sets) {
    Out-Line "`n  [$($Proc.ProcessName).exe  PID $($Proc.Id)]" Cyan
    $m = New-Matcher $Sets
    $progress = [Action[long]] { param($n) Write-Host ("`r  scanned {0:N0} MB..." -f ($n / 1MB)) -NoNewline -ForegroundColor DarkGray }
    $ok = [Memory]::Scan($Proc.Id, $m, [bool]$MappedImageOnly, $progress)
    Write-Host "`r$(' ' * 50)`r" -NoNewline
    if (-not $ok -or [Memory]::Scanned -eq 0) {
        $script:incomplete = $true
        Out-Line "  SCAN FAILED - memory could not be read (run as Administrator). This is NOT a clean result." Red
        return
    }
    $script:scannedCount++
    Out-Line ("  read {0:N0} MB, unreadable {1:N1} MB" -f ([Memory]::Scanned / 1MB), ([Memory]::Failed / 1MB)) DarkGray
    if ($m.Hits.Count -eq 0) { Out-Line "  No listed strings found." Green; return }

    $rank = @{ HIGH = 0; MEDIUM = 1; LOW = 2 }
    $color = @{ HIGH = 'Red'; MEDIUM = 'Yellow'; LOW = 'DarkGray' }
    foreach ($f in ($m.Hits.Values | Sort-Object { $rank[$_.Level] }, Keyword)) {
        $script:totals[$f.Level]++
        Out-Line ("  [FLAG {0,-6}] {1}  (x{2}, first seen in {3} memory)" -f $f.Level, $f.Keyword, $f.Count, $f.Region) $color[$f.Level]
        foreach ($s in $f.Samples) { Out-Line "        > $s" DarkGray }
    }
}

$java = @(Get-Process javaw, java -ErrorAction SilentlyContinue)
if ($java.Count -eq 0) { Out-Line "  No javaw.exe / java.exe running. Start Minecraft first, then run again." Yellow }
foreach ($p in $java) { Invoke-Target $p $javaSets }

if ($Dwm -or (Read-Host "`n  Scan dwm.exe for autoclicker strings too? (Y/N)") -match '^\s*y') {
    $dwmSets = @(@{ Level = 'MEDIUM'; Words = Split-List $DwmWords })
    foreach ($p in @(Get-Process dwm -ErrorAction SilentlyContinue)) { Invoke-Target $p $dwmSets }
}

Out-Line "`n  ------------------------------------------------------------" Cyan
Out-Line ("  Flagged keywords:  HIGH {0}   MEDIUM {1}   LOW {2}   (processes scanned: {3})" -f $totals.HIGH, $totals.MEDIUM, $totals.LOW, $scannedCount) White
if ($script:incomplete -or $scannedCount -eq 0) { Out-Line "  Scan INCOMPLETE - do not treat this as clean." Red }
Out-Line "  A string hit is a lead, not proof: chat messages, server names and window titles can also match." DarkYellow

$path = Join-Path ([Environment]::GetFolderPath('Desktop')) ("Onyx-Strings-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
try { $report | Set-Content -LiteralPath $path -Encoding UTF8; Write-Host "  Report saved: $path" -ForegroundColor Green }
catch { Write-Host "  Could not save report: $($_.Exception.Message)" -ForegroundColor Yellow }
Read-Host "`n  Press Enter to exit" | Out-Null
