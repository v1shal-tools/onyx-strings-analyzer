<div align="center">

```
 ██████╗ ███╗   ██╗██╗   ██╗██╗  ██╗
██╔═══██╗████╗  ██║╚██╗ ██╔╝╚██╗██╔╝
██║   ██║██╔██╗ ██║ ╚████╔╝  ╚███╔╝
██║   ██║██║╚██╗██║  ╚██╔╝   ██╔██╗
╚██████╔╝██║ ╚████║   ██║   ██╔╝ ██╗
 ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝
   M E M O R Y   S T R I N G   A N A L Y Z E R
```

### Find cheat strings in live Minecraft memory with one command

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](#-requirements)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=for-the-badge&logo=windows&logoColor=white)](#-requirements)
[![Read-only](https://img.shields.io/badge/Access-Read--only-2ea44f?style=for-the-badge)](#-safety--privacy)
[![Keywords](https://img.shields.io/badge/Keywords-250%2B-8A2BE2?style=for-the-badge)](#-detection-database)
[![Version](https://img.shields.io/badge/Version-0.2.0-00BCD4?style=for-the-badge)](#)

[Quick start](#-quick-start) • [Results](#-reading-the-results) • [Options](#-options) • [How it works](#-how-it-works) • [Safety](#-safety--privacy) • [FAQ](#-faq--troubleshooting)

</div>

---

## 🔎 Overview

**Onyx Strings** is a screenshare (SS) helper for Minecraft staff. It reads the memory of a running `javaw.exe` / `java.exe` process, extracts **ASCII and UTF-16 strings**, and matches them against a built-in list of cheat clients, modules, packages and loaders.

It does the job of the *Strings* tab in Process Hacker / System Informer, without the manual filtering.

| ⚡ Fast | 🔍 Verifiable | 🛡 Read-only |
|:---:|:---:|:---:|
| Native C# scanner that matches all keywords in one pass | Hit counts, plus surrounding text with `-Detail` | No injection, no memory writes |

> [!IMPORTANT]
> A match is a **lead, not proof**. Only scan a computer with the owner's consent.

---

## 🚀 Quick start

**1.** Launch Minecraft and join a world or server.

**2.** Paste this into CMD, PowerShell or Windows Terminal:

```powershell
powershell -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/v1shal-tools/onyx-strings-analyzer/main/Onyx_Strings.ps1').TrimStart([char]0xFEFF)))"
```

**3.** Check the score box, then the `HIGH` and `MED` lines. Press **R** to rescan or **Q** to quit.

The command downloads the latest script and runs it in memory without installing anything. You can [read the source](./Onyx_Strings.ps1) first.

<details>
<summary><b>Run with options</b></summary>

<br>

Add options after the last closing parenthesis:

```powershell
powershell -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/v1shal-tools/onyx-strings-analyzer/main/Onyx_Strings.ps1').TrimStart([char]0xFEFF))) -Detail -Samples 3"
```

</details>

<details>
<summary><b>Clone and run locally</b></summary>

<br>

```powershell
git clone https://github.com/v1shal-tools/onyx-strings-analyzer.git
cd onyx-strings-analyzer
powershell -ExecutionPolicy Bypass -File .\Onyx_Strings.ps1
```

No Git? Use **Code → Download ZIP**, extract it, and run the last command inside the folder.

</details>

---

## 🖥 Preview

*Illustrative output, not a real scan.*

```text
        M E M O R Y   S T R I N G   A N A L Y Z E R
        v0.2.0  •  read-only  •  indicators, not verdicts
──────────────────────────────────────────────────────────────────────────────
  javaw.exe  PID 9400  •  1.24 GB  •  up 2h 38m  •  fabric-loader-0.19.5-1.21.11
  256 keywords  •  not elevated

╔════════════════════════════════════════════════════════════════════════════╗
║ ██████░░░░░░░░░░░░░░  30/100  GRADE F   RISK CRITICAL                      ║
║ HIGH 4    MED 3    LOW 4                                                   ║
║ 63,143,335 strings  •  2.16 GB  •  27.7s                                   ║
╚════════════════════════════════════════════════════════════════════════════╝

   HIGH   autocrystal            ×14   Combat module
   HIGH   triggerbot             ×15   Combat module
   HIGH   aimassist              ×13   Combat module
   HIGH   examplecheatclient     ×144  Known client
   MED    wtap                   ×16   Combat / utility
   MED    targethud              ×15   Visual / ESP
   MED    selfdestruct           ×1    Combat / utility

   LOW    criticals ×712, refill ×57, fastplace ×8, tracers ×4

  Origin hint  cc/silk (38)
  (package seen in the matching strings; find which jar owns it)

  ✓ JVM: no unrecognized agent or risky flags
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Indicators, not proof. Legit mods/anticheat/chat can contain these strings.

  [R] Rescan   [Q] Quit
```

---

## 🔬 Reading the results

| Level | Meaning | What to do |
|:---:|---|---|
| 🔴 **HIGH** | Distinctive client names, packages and modules | Find the mod or class that owns it |
| 🟡 **MED** | Module names that can also appear in legit tools | Check with `-Detail` and look for related hits |
| ⚪ **LOW** | Generic words and mixin accessors | Ignore unless HIGH or MED hits support it |
| 🧭 **Origin hint** | A package prefix repeated across matches | Search the mods for that package |

**Stronger evidence:** several HIGH hits from the same package, traced to a jar on disk.
**Weak evidence:** a single word inside unrelated text, such as chat or a Windows DLL string.

---

## 🎛 Options

| Option | Default | Description |
|---|:---:|---|
| `-Detail` | off | Show evidence under each HIGH / MED finding |
| `-Samples <n>` | `2` | Evidence strings per finding, used with `-Detail` |
| `-ProcessId <pid>` | auto | Scan a specific Java process |
| `-MinLength <n>` | `5` | Shortest string to extract |
| `-KeywordFile <path>` | none | Load [your own keywords](#-add-your-own-keywords) |
| `-DumpStrings` | off | Save all extracted strings to `%TEMP%` |
| `-NoPause` | off | Run once and exit without prompts |

> [!WARNING]
> `-DumpStrings` saves raw process memory text, which can include **session tokens, chat messages and server addresses**. Do not share the file, and delete it when you are done.

---

## 🧠 How it works

```mermaid
flowchart LR
    A([Find java / javaw]) --> B[Open process<br/>read-only]
    B --> C[List committed<br/>memory regions]
    C --> D[Read in<br/>16 MB chunks]
    D --> E[Extract ASCII<br/>and UTF-16]
    E --> F[Aho-Corasick<br/>keyword match]
    F --> G[Merge<br/>duplicates]
    G --> H([Score and summary])
    A --> I[Check JVM<br/>command line]
    I --> H
```

**Text variants.** Fullwidth labels such as `ＡｕｔｏＣｒｙｓｔａｌ` are converted to plain text, case is ignored, and spacing variants such as `hover totem` and `hovertotem` are merged.

**JVM launch checks.** The command line is also checked for:

| Flag | Why it matters |
|---|---|
| `-javaagent:` | External agent attached to the JVM (known profilers are ignored) |
| `-agentpath:` | Native agent running outside the Java sandbox |
| `-agentlib:jdwp` | Remote debugging and control channel |
| `-Xbootclasspath/p:` or `/a:` | Overrides or extends core Java classes |

---

## 🗂 Detection database

<details>
<summary><b>Show categories and examples</b></summary>

<br>

| Level | Category | Examples |
|:---:|---|---|
| 🔴 3 | Known clients | Client names and domains |
| 🔴 3 | Client packages | Package paths and refmap files |
| 🔴 3 | Combat modules | `AutoCrystal`, `AutoAnchor`, `TriggerBot`, `AimAssist`, `AutoTotem`, `StunSlam` |
| 🔴 3 | Credential stealers | `TokenLogger`, `TokenGrabber`, `SessionStealer` |
| 🟡 2 | Combat / utility | `AutoArmor`, `WTap`, `FastXP`, `GrimBypass`, `SelfDestruct` |
| 🟡 2 | Movement / exploit | `FlyHack`, `PacketFly`, `Nuker`, `ScaffoldWalk` |
| 🟡 2 | Visual / ESP | `PlayerESP`, `ChestESP`, `OreFinder`, `TargetHUD` |
| 🟡 2 | Module settings | `Silent Rotations`, `Click Simulation`, `Glowstone Delay` |
| 🟡 2 | Obfuscators | `Skidfuscator`, `Paramorphism`, `Qprotect` |
| ⚪ 1 | Weak markers | `Criticals`, `FastPlace`, `Tracers` |

The full list is in the `$DefaultKeywords` block of [`Onyx_Strings.ps1`](./Onyx_Strings.ps1).

</details>

### ➕ Add your own keywords

Write one rule per line as `Severity|Category|word1;word2;word3`:

```text
# 3 = HIGH, 2 = MED, 1 = LOW
3|Custom client|mycheatclient;mycheat.jar
2|Custom module|superreach;megaaura
```

```powershell
.\Onyx_Strings.ps1 -KeywordFile .\my-keywords.txt
```

Matching ignores case. Lines starting with `#` are skipped.

---

## 🛡 Safety & privacy

- **Read-only access.** The process is opened with `PROCESS_QUERY_INFORMATION` and `PROCESS_VM_READ` only.
- **No uploads.** The script makes no web requests while scanning. The quick-start command downloads the script itself from this repository.
- **No result files by default.** A file is written only with `-DumpStrings`.
- **Open source.** It is a single `.ps1` file that you can review before running.
- **Sensitive output.** Evidence shown by `-Detail` may contain personal data. Check screenshots before sharing them.

### Limitations

Cheats can rename, encrypt or wipe their strings, so **no hits does not mean the client is clean**. Legit mods, anti-cheat plugins and chat can also produce matches.

---

## 📋 Requirements

- Windows 10 or 11
- 64-bit Windows PowerShell 5.1 or newer
- Minecraft running as `javaw.exe` or `java.exe`
- A Unicode-capable terminal (Windows Terminal looks best)

---

## ❓ FAQ & troubleshooting

<details>
<summary><b>"No java/javaw process found"</b></summary>

<br>

Start Minecraft and wait until you are in-game. To check that the process exists:

```powershell
tasklist /FI "IMAGENAME eq javaw.exe"
```

Some launchers use `java.exe`, which Onyx also checks.

</details>

<details>
<summary><b>"OpenProcess failed"</b></summary>

<br>

Open the terminal as **Administrator** and run the command again. Security software can also block scripts from reading memory.

</details>

<details>
<summary><b>"Running scripts is disabled"</b></summary>

<br>

Use the commands as written. `-ExecutionPolicy Bypass` applies to that run only.

</details>

<details>
<summary><b>The download fails or hangs</b></summary>

<br>

On older Windows builds, TLS 1.2 may need to be enabled. Run this inside PowerShell, then paste the quick-start command **into the same window**, without the leading `powershell -ExecutionPolicy Bypass -Command` and the outer quotes:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
```

Or clone the repository and run it locally.

</details>

<details>
<summary><b>Characters show as boxes or question marks</b></summary>

<br>

Use Windows Terminal, or choose a font such as Cascadia Mono or Consolas.

</details>

<details>
<summary><b>Does it scan the mods folder?</b></summary>

<br>

No, it reads live process memory only. Pair it with a JAR analyzer to check files on disk.

</details>

---

<div align="center">

**Created by [v1shal](https://github.com/v1shal-tools)** • [⭐ Star the repo](https://github.com/v1shal-tools/onyx-strings-analyzer) • [🐛 Report an issue](https://github.com/v1shal-tools/onyx-strings-analyzer/issues)

<sub>Indicators, not verdicts.</sub>

</div>
