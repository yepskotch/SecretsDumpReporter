<h1><img src="https://raw.githubusercontent.com/yepskotch/SecretsDumpReporter/main/logo-password-audit.svg" alt="" width="32" height="32" align="absmiddle"> SecretsDump Reporter</h1>

Parses the output of [Impacket](https://github.com/fortra/impacket)'s `secretsdump.py` (run with `-user-status`) and produces a self-contained HTML report and a CSV file for further analysis.

![SecretsDump Reporter summary with sidebar navigation and password charts](https://raw.githubusercontent.com/yepskotch/SecretsDumpReporter/main/screenshot.png?v=1.4.0)

## Features

- **Account summary** — enabled/disabled counts for users and computers
- **Password reuse analysis** — groups accounts sharing the same NT hash, with enabled accounts highlighted
- **Blank password detection** — flags accounts with no password set
- **LM hash detection** — flags accounts with LM hashing enabled (trivially crackable)
- **Sensitive account detection** — flag privileged or service accounts using a regex pattern or file
- **Potfile integration** — match a hashcat `.potfile` to surface cracked passwords in the report
- **Common password words** — chart the most frequent runs of 3 or more letters across distinct cracked user passwords, ignoring case. The chart appears only in the full report.
- **Two HTML reports** — full report with clickable hashes/passwords and a redacted version safe to share
- **Full-width report layout** — a sticky sidebar keeps report sections within reach on desktop and moves above the content on narrow screens
- **CSV export** — full account list with reuse group, cracked password, blank password, LM hash and sensitive flags
- **Self-contained output** — the HTML report embeds all assets (logo, CSS, JS); no internet connection required to view it
- No external Python dependencies — stdlib only

## Installation

Requires Python 3.10+.

Install from PyPI:

```
pip install secretsdump-reporter
```

Or with pipx for an isolated, globally available command:

```
pipx install secretsdump-reporter
```

Or run directly from source without installing:

```
python3 sdr.py <secretsdump_output.txt>
```

## Input format

secretsdump must be run with `-user-status` to include account status in the output:

```
secretsdump.py -user-status -outputfile dump <target>
```

This writes the results to `dump.ntds` (among other files). Pass that file to `secretsdump-reporter`:

```
secretsdump-reporter dump.ntds
```

Expected line format:

```
domain\username:RID:LM_hash:NT_hash::: (status=Enabled|Disabled)
```

Computer accounts (ending in `$`) are automatically distinguished from user accounts.

## Usage

```
secretsdump-reporter <secretsdump_output.txt>
```

### Options

| Flag | Description |
|---|---|
| `input` | Path to the secretsdump output file |
| `-o / --output` | Base name for output files (default: input filename without extension) |
| `-p / --potfile` | Path to a hashcat `.potfile` to match cracked passwords |
| `-s / --sensitive` | Regex pattern or path to a file of patterns to flag sensitive accounts |

### Example

```
secretsdump-reporter dump.ntds
secretsdump-reporter dump.ntds -o results/report
secretsdump-reporter dump.ntds -p hashcat.potfile -o results/report
secretsdump-reporter dump.ntds -p hashcat.potfile -s "admin|svc_|krbtgt" -o results/report
secretsdump-reporter dump.ntds -p hashcat.potfile -s sensitive.txt -o results/report
```

The sensitive patterns file accepts one regex per line; lines starting with `#` are treated as comments:

```
# Privileged accounts
^administrator$
^krbtgt$

# Service accounts
^svc_
_adm$
```

## Output files

| File | Description |
|---|---|
| `<base>.html` | Full HTML report — NT hashes and cracked passwords are clickable to copy |
| `<base>_redacted.html` | Redacted report — hashes partially obscured, passwords hidden; safe to share |
| `<base>.csv` | Full account list — domain, username, RID, NT hash, type, status, reuse group, cracked password |
