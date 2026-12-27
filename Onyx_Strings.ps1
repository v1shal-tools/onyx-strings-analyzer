#requires -version 5.1
<#
  Onyx Strings Analyzer  -  Created by v1shal
  Read-only scan of javaw.exe / java.exe memory (optionally dwm.exe) for known cheat strings.

  -KeywordFile      extra keywords, one per line (flagged MEDIUM)
  And if u are reading this ur gay 

#>
param([string]$KeywordFile)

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

# ---------------- interface ----------------
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$TL=[string][char]0x256D; $TR=[string][char]0x256E; $BL=[string][char]0x2570; $BR=[string][char]0x256F
$H=[string][char]0x2500; $V=[string][char]0x2502; $Dot=[string][char]0x25CF; $Arrow=[string][char]0x2514
$Full=[string][char]0x2588; $Shade=[string][char]0x2591
$Width = 70
$Colors = @{ HIGH = 'Red'; MEDIUM = 'Yellow'; LOW = 'Gray' }
$report = New-Object System.Collections.Generic.List[string]

function Out-Line([string]$Text, [ConsoleColor]$Color = 'Gray') { Write-Host $Text -ForegroundColor $Color; $report.Add($Text) }

# Rounded panel with a title. A line can start with "Color|" to set its own text color.
function Out-Box([string[]]$Lines, [ConsoleColor]$Color = 'Cyan', [string]$Title = '') {
    $top = if ($Title) { "$H $Title " } else { '' }
    Out-Line ("  $TL" + $top + ($H * ($Width - $top.Length)) + $TR) $Color
    foreach ($l in @('') + $Lines + @('')) {
        $ink = 'White'; $text = $l
        if ($l -match '^(Red|Yellow|Green|Gray|DarkGray|Cyan|White)\|(.*)$') { $ink = $matches[1]; $text = $matches[2] }
        if ($text.Length -gt $Width - 3) { $text = $text.Substring(0, $Width - 3) }
        $text = $text.PadRight($Width - 3)
        Write-Host "  $V   " -ForegroundColor $Color -NoNewline
        Write-Host $text -ForegroundColor $ink -NoNewline
        Write-Host $V -ForegroundColor $Color
        $report.Add("  $V   $text$V")
    }
    Out-Line ("  $BL" + ($H * $Width) + $BR) $Color
}

function Show-Header {
    Clear-Host
    Write-Host ""
    $art = @(
        ' #####   ##    ##  ##    ##  ##    ##',
        '##   ##  ###   ##   ##  ##    ##  ## ',
        '##   ##  ## #  ##    ####      ####  ',
        '##   ##  ##  # ##     ##      ##  ## ',
        ' #####   ##   ###     ##     ##    ##')
    $shade = 'White', 'Cyan', 'Cyan', 'DarkCyan', 'DarkCyan'
    for ($i = 0; $i -lt $art.Count; $i++) { Write-Host ("                " + $art[$i].Replace('#', $Full)) -ForegroundColor $shade[$i] }
    Write-Host "`n              S T R I N G S    A N A L Y Z E R" -ForegroundColor White
    Write-Host "                      Created by - v1shal" -ForegroundColor DarkCyan
    Write-Host ("  " + ($H * ($Width + 2))) -ForegroundColor DarkCyan
    Write-Host ""
}

function Show-Status([string]$Label, [bool]$Good, [string]$Text, [ConsoleColor]$BadColor = 'Red') {
    $c = if ($Good) { 'Green' } else { $BadColor }
    Write-Host "     $Dot " -ForegroundColor $c -NoNewline
    Write-Host $Label.PadRight(18) -ForegroundColor Gray -NoNewline
    Write-Host $Text -ForegroundColor $c
}

function Show-Menu {
    Show-Header
    $java = @(Get-Process javaw, java -ErrorAction SilentlyContinue)
    $mc = if ($java.Count) { "Running (PID $(($java.Id) -join ', '))" } else { "Not running" }
    $adm = if ($admin) { "Yes" } else { "No - results may be incomplete" }
    Show-Status 'Minecraft / Java' ($java.Count -gt 0) $mc
    Show-Status 'Administrator' $admin $adm Yellow
    Write-Host ""
    $report.Clear()
    Out-Box @(
        "[1]  Full scan       javaw.exe + dwm.exe",
        "[2]  Java scan       javaw.exe, all memory",
        "[3]  Quick scan      javaw.exe, Image + Mapped only",
        "[4]  Clicker scan    dwm.exe only",
        "",
        "DarkGray|[Q]  Quit") Cyan 'MENU'
    $report.Clear()
}

function Invoke-Target($Proc, [hashtable[]]$Sets, [bool]$Quick) {
    Out-Line ""
    Out-Line ("  $H$H $($Proc.ProcessName).exe (PID $($Proc.Id)) " + ($H * 40)) Cyan
    $m = New-Matcher $Sets
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $tick = @{ n = 0 }
    $progress = [Action[long]] {
        param($bytes)
        $pos = $tick.n++ % 20
        $bar = ($Shade * $pos) + ($Full * 5) + ($Shade * (19 - $pos))
        Write-Host ("`r     {0}  {1,7:N0} MB  {2,4:N0}s" -f $bar, ($bytes / 1MB), $clock.Elapsed.TotalSeconds) -NoNewline -ForegroundColor Yellow
    }
    Write-Host "     Scanning..." -NoNewline -ForegroundColor Yellow
    $ok = [Memory]::Scan($Proc.Id, $m, $Quick, $progress)
    Write-Host "`r$(' ' * 70)`r" -NoNewline
    if (-not $ok -or [Memory]::Scanned -eq 0) {
        $script:failed++
        Out-Box @("SCAN FAILED - memory could not be read.", "Run as Administrator. This is NOT a clean result.") Red
        return
    }
    $script:scanned++
    Out-Line ("     {0:N0} MB read | {1:N1} MB unreadable | {2:N0}s" -f ([Memory]::Scanned / 1MB), ([Memory]::Failed / 1MB), $clock.Elapsed.TotalSeconds) DarkGray
    if ($m.Hits.Count -eq 0) { Out-Line "     $Dot No listed strings found." Green; return }

    foreach ($level in 'HIGH', 'MEDIUM', 'LOW') {
        $group = @($m.Hits.Values | Where-Object { $_.Level -eq $level } | Sort-Object Keyword)
        if (-not $group.Count) { continue }
        $script:totals[$level] += $group.Count
        Out-Line ""
        Out-Line ("     [ $level ]  $($group.Count) keyword(s)") $Colors[$level]
        Out-Line ("     {0,-32}{1,7}  {2}" -f 'KEYWORD', 'HITS', 'MEMORY') DarkGray
        Out-Line ("     " + ($H * 50)) DarkGray
        foreach ($f in $group) {
            Out-Line ("     {0,-32}{1,7}  {2}" -f $f.Keyword, $f.Count, $f.Region) $Colors[$level]
            foreach ($x in $f.Samples) {
                if ($x.Length -gt 68) { $x = $x.Substring(0, 65) + '...' }
                Out-Line "       $Arrow $x" DarkGray
            }
        }
    }
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not [Environment]::Is64BitProcess) { Write-Host "  Run this in 64-bit PowerShell." -ForegroundColor Red; Read-Host "  Press Enter to exit"; return }
try { [Memory]::EnableDebug() } catch { }
try { $Host.UI.RawUI.WindowTitle = 'Onyx Strings Analyzer - v1shal' } catch { }

while ($true) {
    Show-Menu
    $choice = (Read-Host "`n   Select").Trim().ToUpper()
    if ($choice -eq 'Q') { break }
    if ($choice -notin '1', '2', '3', '4') { continue }

    Show-Header
    $script:totals = @{ HIGH = 0; MEDIUM = 0; LOW = 0 }
    $script:scanned = 0; $script:failed = 0
    $report.Add("Onyx Strings Analyzer - Created by v1shal - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') - mode $choice")
    $missing = $false

    if ($choice -ne '4') {
        $java = @(Get-Process javaw, java -ErrorAction SilentlyContinue)
        if (-not $java.Count) { $missing = $true; Out-Line "  javaw.exe is not running." Red }
        foreach ($p in $java) { Invoke-Target $p $javaSets ($choice -eq '3') }
    }
    if ($choice -in '1', '4') {
        $dwm = @(Get-Process dwm -ErrorAction SilentlyContinue)
        if (-not $dwm.Count) { $missing = $true; Out-Line "  dwm.exe not found." Red }
        foreach ($p in $dwm) { Invoke-Target $p @(@{ Level = 'MEDIUM'; Words = Split-List $DwmWords }) $false }
    }

    $incomplete = $missing -or $script:failed -gt 0 -or $script:scanned -eq 0
    if ($totals.HIGH) { $verdict = 'CHEAT STRINGS FOUND - review HIGH hits'; $vc = 'Red' }
    elseif ($totals.MEDIUM -or $totals.LOW) { $verdict = 'SUSPICIOUS - check the hits by hand'; $vc = 'Yellow' }
    elseif ($incomplete) { $verdict = 'INCOMPLETE - not a clean result'; $vc = 'Red' }
    else { $verdict = 'NO LISTED STRINGS FOUND'; $vc = 'Green' }
    $lines = @("$vc|$verdict", "")
    $max = [Math]::Max(1, ($totals.Values | Measure-Object -Maximum).Maximum)
    foreach ($level in 'HIGH', 'MEDIUM', 'LOW') {
        $fill = [int][Math]::Ceiling(30 * $totals[$level] / $max)
        $lines += "$($Colors[$level])|{0,-8}{1}  {2}" -f $level, (($Full * $fill) + ($Shade * (30 - $fill))), $totals[$level]
    }
    $lines += "", "Processes scanned: $($script:scanned)"
    if ($incomplete) { $lines += "Red|Warning: part of this scan did not run." }
    $lines += "DarkGray|A hit is a lead, not proof (chat and window titles can match)."
    Out-Line ""
    Out-Box $lines $vc 'RESULT'

    $path = Join-Path ([Environment]::GetFolderPath('Desktop')) ("Onyx-Strings-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    try { $report | Set-Content -LiteralPath $path -Encoding UTF8; Write-Host "  Report saved: $path" -ForegroundColor Green }
    catch { Write-Host "  Could not save report: $($_.Exception.Message)" -ForegroundColor Yellow }
    Read-Host "`n  Press Enter to return to the menu" | Out-Null
}
