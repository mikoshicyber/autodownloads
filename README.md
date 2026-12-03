# Autodownload

`autodownload.py` is a JSON plugin-based file downloader and updater for Linux and Windows. The script discovers current links to installers and other artifacts, downloads files using `aria2c`, resumes interrupted downloads, and removes older completed versions according to plugin rules.

This documentation applies to script version **`2026.12.04.1`**.

## Features

- Four source types: direct URL, HTML/GitHub/SourceForge, JSON API, and recursive directory traversal.
- Run all plugins, a single plugin, or multiple selected plugins.
- Parallel downloads, retries, and download resumption using `aria2c` and `.aria2` control files.
- Skip existing completed versioned files; for GitHub Releases, check SHA-256 before downloading if the API provides a `digest`.
- For unversioned HTTP(S) files without a published checksum, update in place using aria2 conditional GET and remote timestamps; staged SHA-256 comparison remains available.
- Check MSI signatures and reject HTML pages incorrectly returned instead of files.
- Remove outdated versions after successful downloads or manually using `--clear`.
- Protect individual destination files with `.lock` files; optionally maintain separate logs for selected plugins.

## Requirements

- Linux and Windows: atomic creation of `.lock` files is used for download locking. Optional log serialization uses `fcntl.flock` on Linux and named mutexes on Windows.
- Python **3.9+**.
- Python packages: `requests`, `beautifulsoup4`, `lxml`, and `natsort`.
- The `aria2c` utility available in `PATH`.
- Read access to the plugin directory and write access to the download directory and, when file logging is enabled, the log directory.

### Getting started (Debian/Ubuntu)

The following instructions assume that `autodownload.py`, `requirements.txt`, and the `plugins/` directory are located in `/scripts`. Run system package installation commands as `root` (or using `sudo`). The download directory must be writable by the user running the script.

**Option 1 — system Python packages (for running `./autodownload.py` directly):**

```bash
apt-get update
apt-get install -y python3 python3-requests python3-bs4 python3-lxml python3-natsort aria2
mkdir -p /mnt/hdd1/shares/autodownloads
chmod +x /scripts/autodownload.py
cd /scripts
./autodownload.py --list
```

**Option 2 — Python virtual environment and `requirements.txt`:**

```bash
apt-get update
apt-get install -y python3 python3-venv python3-pip aria2
cd /scripts
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
mkdir -p /mnt/hdd1/shares/autodownloads
.venv/bin/python autodownload.py --list
```

When using `venv`, run the script through `.venv/bin/python`: the `#!/usr/bin/python3` shebang selects the system Python when the script is executed directly. A virtual environment allows dependencies to be installed with `pip` without modifying system Python packages (particularly relevant for Debian 12+).

Verify the dependencies for the selected option:

```bash
python3 -c 'import requests, bs4, lxml, natsort'
command -v aria2c
```

For the `venv` option, replace `python3` in the first verification command with `.venv/bin/python`.

First run after setup:

```bash
./autodownload.py --run ollama
```

When using `venv`, run `.venv/bin/python autodownload.py --run ollama` instead of the last command.

## Directory layout

Example project structure:

```text
/scripts/
├── autodownload.py
├── autodownload.bash
├── requirements.txt
├── plugins/
│   ├── ollama.json
│   ├── blender.json
│   └── tesseract.json
└── autodownload.log
```

The script uses the following default paths:

| Purpose | Path |
| --- | --- |
| Plugin configurations | `plugins/` next to the script |
| Downloaded files | `/mnt/hdd1/shares/autodownloads/` (Linux default); `AUTODOWNLOAD_DIR` |
| Persistent staging directory (when needed) | `.autodownload-stage/` inside the download directory |
| Quarantine for invalid files | `.autodownload-stage/.invalid/` |
| General log (optional) | `autodownload.log` next to the script |

The download directory is configured using the `AUTODOWNLOAD_DIR` environment variable (an absolute or relative path). On Linux, the default is `/mnt/hdd1/shares/autodownloads/`; on Windows, the variable is required for downloads and cleanup. Relative paths are resolved against the current working directory. There is no separate CLI option. The staging directory is created inside the download directory only when needed for staged downloads or quarantine; on Linux, its permissions are set to `0777` when staging downloads. Consider access by other local users to this directory.

## Usage

The commands below assume Linux, `/scripts` as the current directory, and an executable script (`chmod +x autodownload.py`). You can use `python3 autodownload.py` instead of `./autodownload.py`. On Windows, install dependencies using `python -m pip install -r requirements.txt`, ensure `aria2c` are available in `PATH`, set `$env:AUTODOWNLOAD_DIR = 'D:\Downloads'` in PowerShell, and use `python autodownload.py --run`. On Linux, override the directory using `AUTODOWNLOAD_DIR=/path/to/downloads ./autodownload.py --run`.

| Command | Purpose |
| --- | --- |
| `./autodownload.py` | Download files for all plugins |
| `./autodownload.py --run` | Same as above |
| `./autodownload.py --run ollama` | Run one plugin |
| `./autodownload.py --run ollama blender` | Run multiple plugins |
| `./autodownload.py --run ollama --run blender` | Alternative syntax for multiple plugins |
| `./autodownload.py --list` | List plugin names |
| `./autodownload.py --create example` | Create the `plugins/example.json` template |
| `./autodownload.py --create-tui` | Create a plugin using an interactive terminal form |
| `./autodownload.py --edit example` | Open the plugin using `$EDITOR`, if set; create it if missing |
| `./autodownload.py --clear` | Remove older completed versions using all plugin rules |
| `./autodownload.py --clear farmanager` | Remove older versions using only the selected plugin rules |
| `./autodownload.py --clear farmanager blender` | Remove older versions using multiple selected plugins |
| `./autodownload.py --rename` | Remove the filename portion after the `?` character |
| `./autodownload.py --version` | Display the script version |
| `./autodownload.py --help` / `./autodownload.py -h` | Display the complete built-in help |

Additional options:

```bash
./autodownload.py --run ollama blender --debug
./autodownload.py --run ollama --log
AUTODOWNLOAD_LOG=1 ./autodownload.py --run ollama
./autodownload.py --run ollama --log-file /scripts/ollama-run.log
```

`--debug` enables detailed discovery and download planning messages without enabling file logging. File logging is disabled by default; existing log files are left untouched. Use `--log`, `--log-file PATH`, or set `AUTODOWNLOAD_LOG=1` to enable it. The environment variable also accepts `true`, `yes`, or `on` (case-insensitive); other values, including `0`, leave file logging disabled unless a logging option is supplied. On Windows (PowerShell), use `$env:AUTODOWNLOAD_LOG = '1'`. `--log-file` enables logging and takes precedence over the default log path; the log directory must already exist.

> **Warning:** `--clear` immediately removes matching older files. There is no separate `--dry-run` mode in this version. `--rename` also changes filenames in subdirectories of the download directory.

### Interactive plugin creation

```bash
./autodownload.py --create-tui
```

The ASCII form uses Python's `curses` module and requires an interactive terminal of at least 60 columns and 12 rows. On Linux, no additional Python package is required when `curses` is available. On Windows, install the optional `windows-curses` package with `python -m pip install windows-curses`, then run `python autodownload.py --create-tui`. No download directory is required for plugin creation.

- Basic mode shows only fields relevant to the selected source. Use Tab/Enter or Up/Down to select a field; Shift+Tab moves backward. Each selected field has a short explanation below the form. Select the source type using Left/Right or digits 0–3: direct file, website/releases, JSON API, or recursive directory.
- Enter the plugin name, source URL and filename regex. A single regex is entered directly, e.g. `^app-.*\.exe$` (no JSON escaping). For multiple rules, a JSON array of strings is also accepted. Rules are required for types 1 and 3; for types 0 and 2 they are optional and used for version detection and cleanup. `Latest files` selects the number of matching files (0 = all) for types 1 and 3.
- For type 2, enter a dotted JSON path such as `architecture.64bit.url`; numeric segments are array indices (e.g. `assets.0.url`). For literal numeric keys or keys containing dots, use a JSON array instead. An empty path selects the root. Type 3 also shows the required directory regex.
- F3 toggles advanced settings: output filename, proxy (URL or JSON object), aria2 (JSON object), explicit redirect resolution and, for type 3, recursive search limits. Defaults are used unless changed; values entered in advanced mode are retained when it is hidden. Left/Right, Home/End, Backspace and Delete edit text; Ctrl+U clears a text field. The form scrolls automatically. Non-ASCII input is displayed as `?` but preserved in JSON.
- F2 validates and saves a pretty-formatted JSON file in `plugins/NAME.json`. Existing files are never overwritten. Errors are displayed below the form. Esc or Ctrl+C cancels without saving. No editor, network request or download is started.

`--create-tui` is a separate operating mode and cannot be combined with `--run`, `--clear`, `--create`, `--edit`, `--list` or `--rename`. File logging remains optional; the interactive screen and entered field values are not copied into the log.

### Bash completion

The `autodownload.bash` file provides completion for all command-line options of `autodownload.py`, including `-h`, `--help`, `--version`, `--create`, `--create-tui`, `--edit`, `--clear`, `--run`, `--list`, `--debug`, `--log`, `--rename`, and `--log-file`. It requires Bash 4+ and GNU `readlink` (provided by `coreutils` on Linux). No Python process, plugin parsing, or network requests are required for completion.

To enable completion in the current Bash session:

```bash
cd /scripts
source ./autodownload.bash
```

To enable it automatically in future sessions, add `source /scripts/autodownload.bash` to `~/.bashrc`. For system-wide installation on Debian/Ubuntu, run the following commands as root or with `sudo`:

```bash
apt-get install -y bash-completion
install -m 0644 /scripts/autodownload.bash /etc/bash_completion.d/autodownload
```

The system-wide configuration is loaded by `bash-completion` in new interactive Bash sessions where that package is enabled. To use it immediately, source the file as shown above.

Examples (`<TAB>` means pressing Tab):

```text
./autodownload.py --<TAB>
./autodownload.py --run <TAB>
./autodownload.py --run ollama <TAB>
./autodownload.py --run ollama --run <TAB>
./autodownload.py --edit <TAB>
./autodownload.py --create pl<TAB>
./autodownload.py --log-file /tmp/<TAB>
./autodownload.py --run=ol<TAB>
./autodownload.py --clear <TAB>
./autodownload.py --clear farmanager <TAB>
./autodownload.py --clear=far<TAB>
./autodownload.py --clear farmanager --clear <TAB>
```

- `--run`, `--clear`, and `--edit` complete existing plugin names from the `plugins/` directory next to the resolved script, including when called through a symbolic link. Both `--run` and `--clear` accept multiple plugin names and repeated options.
- `--create` suggests the default name `plugin` only if `plugin.json` does not exist; enter any new name manually. Existing plugin names are not suggested for creation.
- `--log-file` completes local files and directories. A new log filename can be entered manually.
- Completion works for direct invocations (`./autodownload.py`, `/scripts/autodownload.py`, or `autodownload.py` in `PATH`). It does not override completion for `python`, `python3`, or other interpreters, including explicit `venv` interpreter invocations.

### Concurrent runs

Plugins are processed sequentially within one invocation, while files belonging to the current plugin can be downloaded in parallel. Plugin names and link discovery are no longer locked: separate processes can run the same or different plugins concurrently.

Before downloading, the script atomically creates `<destination>.lock` next to the final file in the main download directory (for example, `OllamaSetup.exe.lock`). This also applies to files downloaded via `.autodownload-stage/`. If the lock exists, the file is skipped immediately without waiting or reporting a download error. Other files continue to be processed. The `.lock` suffix is reserved and cannot be used for download destinations.

The lock contains the owner process PID (`PID=12345`) and is removed on normal completion or handled errors. Forced termination or a power failure can leave a stale lock. It is not removed automatically: check that neither the owning script nor its download process is still writing the file before manually removing the lock. PID reuse and shared directories make the PID alone insufficient to prove that the lock is stale. Do not delete active locks.

Automatic cleanup, `--clear`, and `--rename` skip locked files and acquire file-specific locks before modifying files. Lock markers themselves are never cleaned up or renamed. No plugin-wide or directory-wide download lock is used.

When file logging is enabled and one or more selected plugins are run, the default log is named `autodownload.ollama.log` or `autodownload.blender__ollama.log` (names are sorted). A full run uses `autodownload.log`. When the same `--log-file` is specified, writes are serialized using a file lock on Linux or a named mutex on Windows. **The log is overwritten at the start of each run with file logging enabled**, not appended to.

## Plugins

Each `plugins/NAME.json` file is a separate plugin. JSON with `//` and `/* ... */` comments is supported. All `.json` plugins in the directory are considered during a full run.

### Source types

| `type` | Source | How it works |
| --- | --- | --- |
| `0` | Direct URL | Passes the URL to the downloader; if the filename cannot be determined, resolves the HTTP redirect using `requests` first |
| `1` | HTML, GitHub Releases, SourceForge | Discovers links and filters them using `rules`; uses the Releases API for GitHub |
| `2` | JSON API or manifest | Extracts URLs using the `path` field |
| `3` | Nested HTML directories | Traverses subdirectories using `search_regex` and filters files using `rules` |

If `type` is not specified, it defaults to `1`.

### Plugin fields

| Field | Purpose |
| --- | --- |
| `url` | Source URL of a file, page, directory, or JSON API |
| `type` | Source type: `0`, `1`, `2`, or `3` |
| `rules` | Array of filename regular expressions; used for discovery with `type: 1` and `type: 3`, and for version detection and outdated version cleanup with all types |
| `tail` | Number of last links after natural sorting of normalized filenames (`0` means all); used for discovery with `type: 1` and `type: 3` |
| `path` | Array of JSON keys and array indices; used only with `type: 2` |
| `out` | Override the local filename; an empty string uses the filename from the URL or final redirect |
| `proxy` | Plugin-specific proxy: a URL string or an object with `all`, `http`, `https`, `ftp`, and `no_proxy` keys |
| `aria2` | Object containing custom `aria2c` settings |
| `request_connect_timeout` | Connection timeout for metadata and redirect requests, in seconds (default: `10`) |
| `request_read_timeout` | HTTP read timeout, in seconds (default: `45`) |
| `request_retries` | Number of HTTP request retries (default: `2`) |
| `request_retry_wait` | Base delay between retries, in seconds (default: `2`) |
| `sourceforge_mirror` | Select a SourceForge mirror using `use_mirror` |
| `sourceforge_platform` | Informational platform setting; does **not constrain** `latest/download` by itself |

Regular expressions in `rules` are matched against filenames case-insensitively. Discovery uses `re.match()`, which matches from the beginning of the filename; version detection and cleanup use `re.search()`. In JSON, backslashes must be escaped: `\\.` instead of `\.`.

With `type: 0` and `type: 2`, `rules` **does not filter downloaded URLs**; it determines which filenames are considered versioned and eligible for subsequent cleanup. In the current implementation, `tail` also does not limit the list of URLs obtained from JSON (`type: 2`).

#### Automatic release filename parsing

Before comparing versions, the script automatically strips a trailing build date (`YYYYMMDD`) and hexadecimal hash (7–40 characters; an all-digit hash is accepted only if a matching rule also accepts a hexadecimal letter in its first position) when preceded by a dotted version and the date is valid. Separators `_`, `-`, `.` and compound extensions are supported. Architecture, other filename components and extensions are preserved. Ambiguous suffixes, including standalone dates or hashes, are retained. Actual filenames and matching against `rules` are unchanged. The same parser is used for release sorting, download planning, and cleanup. A filename is versioned only if it matches a rule. A named regex group `(?P<version>...)` explicitly selects a numeric version (digits separated by dots, or a compact integer of any length), optionally followed by a revision separated by `_` or `-` and an optional single letter (e.g. `8.23.0_11` or `2.7.10-I001`). Matching named groups take precedence; conflicting or nonnumeric captures make the filename unversioned. Without a named group, the parser checks which numeric tokens can vary while still matching the same rule over the same filename span. One such token is accepted. Two tokens are accepted only if the first is a dotted version and the second is an immediately adjacent 1–3 digit revision, separated by `_` or `-` with an optional single letter; both must be variable under the same matching rule. Architecture tokens are excluded from automatic detection. The main version is compared before the revision, and the separator, revision label and architecture are retained in the family. For longer or ambiguous revisions, use the named group. Literal numbers remain fixed. Rules with broad wildcards can still yield ambiguous or unintended candidates; use the named group for precise control. No matching rule, no variable token, or unresolved ambiguity means the file is unversioned: it follows the unversioned download policy and is excluded from version cleanup. Rules are applied to the original local filename, including any `out` override. `tail` sorts normalized filenames naturally, using naturally sorted original URLs for ties. Directory traversal (`search_tail`) is unchanged.

For example, `^Tesseract(?P<version>[0-9]+)\\.zip$` (JSON escaping) recognizes `Tesseract554.zip` as version `554`. `^app-2026\\.exe$` has no variable version. With no `rules`, even `app-1.2.exe` is treated as unversioned. For direct and JSON sources, add matching rules if immutable versioned downloads or version cleanup are desired.

Example `plugins/farmanager.json`:

```json
{
  "url": "https://github.com/FarGroup/FarManager/releases/latest",
  "type": 1,
  "rules": [
    "^Far_(?P<version>[0-9]+(?:\\.[0-9]+){3})_x64_[0-9]{8}_[0-9a-f]{7,40}\\.msi$"
  ],
  "tail": 1
}
```

Examples: `curl-8.23.0_10-win64-mingw.zip` is older than `curl-8.23.0_11-win64-mingw.zip`; `OpenVPN-2.7.9-I002-amd64.msi` is older than `OpenVPN-2.7.10-I001-amd64.msi`. Both files in a family must match the applicable rules.

Manual and automatic cleanup use the same normalization. Equal versions are retained. Remove obsolete `cleanup_ignore`, `version_regex`, `version_family` and `fallback_url` fields from older plugins; for an anti-bot-protected source, set an accessible URL directly in `url`. The example uses GitHub Releases.

#### Source-specific settings

- `resolve_redirect`: optional boolean (default `false`). Forces redirect resolution before downloading; if the original URL has a valid filename, the resolved filename must match it. The configured `aria2.user_agent` is used for the redirect request, otherwise the default browser user agent is used. Direct, HTML, JSON, recursive, GitHub and SourceForge sources use the same download preparation pipeline. URLs without an identifiable output name and SourceForge download URLs are resolved automatically. A SourceForge latest URL is resolved only once. GitHub release digests are collected before redirect resolution. Redirects to Metalink documents are rejected; no extra redirect probe is made for ordinary file URLs unless requested. The configured `aria2.user_agent` (or `user-agent`) is also used for metadata requests and aria2 downloads; defaults remain source-dependent.
- HTTP discovery and redirect resolution share the `request_*` timeout and retry settings. Each redirect hop applies the configured proxy and `no_proxy` exclusions (host/domain, IP, CIDR or `*`), independently of environment proxies. Redirect probes use a streamed GET with `Range: bytes=0-0` without reading the response body, including servers that ignore Range. TLS verification remains enabled. A 45-second time budget covers redirect hops and retries; it is not a strict wall-clock timeout (DNS and socket reads can exceed it). Only aria2c downloads file contents.
- Migration: the former Inkscape-specific signed EXE handling is no longer implicit; use filename rules that accept the actual signed and unsigned names (for example, replace `-x64\\.exe$` with `-x64(?:\\.signed)?\\.exe$` in the JSON rule). For LibreOffice, add `"resolve_redirect": true` and configure `aria2.user_agent` and `aria2.no_want_digest_header` explicitly. GitHub and SourceForge protocol support remains built in.

For LibreOffice, merge these fields into the existing plugin (retain its existing `aria2` options):

```json
{
  "resolve_redirect": true,
  "aria2": {
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:151.0) Gecko/20100101 Firefox/151.0",
    "no_want_digest_header": true
  }
}
```

#### Additional fields for `type: 3`

| Field | Purpose | Default |
| --- | --- | --- |
| `search_regex` | Required `re.search()` expression for subdirectory names or paths | None |
| `search_tail` | Number of last matching directories at each level; `0` means all | `0` |
| `max_depth` | Maximum recursive traversal depth | `3` |
| `max_pages` | Maximum number of HTML pages processed | `100` |

Traversal is restricted to the original host and directory tree. Auxiliary links containing `?stats=` and `?mirrorlist=` parameters are excluded. Directories are selected using natural sorting.

### Examples

#### Type 0: direct URL with a fixed filename

`plugins/aimp.json`:

```json
{
  "type": 0,
  "url": "https://aimp.ru/?do=download.file&id=3",
  "rules": [
    "^aimp_[0-9.]+_w64\\.exe$"
  ]
}
```

Because the original URL does not contain the installer filename, the script first resolves the final URL using `requests` and downloads the file using `aria2c`.

#### Type 1: GitHub Releases

`plugins/ollama.json`:

```json
{
  "type": 1,
  "url": "https://github.com/ollama/ollama/releases/latest",
  "rules": [
    "^OllamaSetup\\.exe$"
  ],
  "tail": 1
}
```

The script selects the required release asset using the GitHub API. If GitHub provides a `digest` for the selected file, its SHA-256 hash is compared with the local copy before downloading.

#### Type 2: JSON manifest

`plugins/tesseract.json`:

```json
{
  "type": 2,
  "url": "https://raw.githubusercontent.com/ScoopInstaller/Main/master/bucket/tesseract.json",
  "path": ["architecture", "64bit", "url"],
  "rules": [
    "^tesseract-ocr-w64-setup-v?[0-9]+(?:\\.[0-9]+)+\\.exe$"
  ]
}
```

`path` sequentially selects `architecture` → `64bit` → `url` from the JSON document. The result must contain a single URL or an array of URLs. File availability and freshness depend on updates to the third-party manifest.

#### Type 3: recursive search for Blender MSI

`plugins/blender.json`:

```json
{
  "type": 3,
  "url": "https://mirror.blender.org/release/",
  "search_regex": "^Blender[0-9]+\\.[0-9]+/$",
  "rules": [
    "^blender-[0-9]+(?:\\.[0-9]+){2}-windows-x64\\.msi$"
  ],
  "search_tail": 2,
  "tail": 1,
  "max_depth": 2,
  "max_pages": 20
}
```

The script checks the two latest Blender branches and selects the latest matching MSI file. Neither the filename nor the version is hardcoded in the plugin URL. This is an example configuration; remote server availability depends on the network.

## aria2 settings

The `DEFAULT_ARIA2` values in the script:

```json
{
  "split": 4,
  "max_connection_per_server": 4,
  "max_tries": 3,
  "retry_wait": 2,
  "connect_timeout": 10,
  "timeout": 10,
  "max_concurrent_downloads": 4
}
```

Each plugin can override the required settings within `aria2`. For example:

```json
{
  "aria2": {
    "split": 4,
    "timeout": 120,
    "max_tries": 5
  }
}
```

This snippet shows only the `aria2` object; it must be included within a complete JSON plugin when used.

Additional supported settings include `auto_save_interval`, `min_split_size`, `file_allocation`, `lowest_speed_limit`, `user_agent`, `referer`, `conditional_get`, `content_disposition_default_utf8`, `no_want_digest_header`, `http_accept_gzip`, and `out`. Most options accept both underscore-separated and hyphenated names; the aliases `s`, `x`, and `j` are also available for their corresponding numeric settings.

For SourceForge, the script uses separate default connection and timeout settings; a custom `aria2` object takes precedence. The `max_concurrent_downloads` setting controls the number of parallel download tasks within the script; the maximum of the current plugin's downloads' settings and the default value (`4`) is used.

## Downloaded file handling

### Files with a version in the filename

Examples: `blender-5.3.0-windows-x64.msi`, `7z2600-x64.exe`, `OpenShot-v3.5.1-x86_64.exe`.

- If a completed file already exists and passes the applicable validation checks, it is not downloaded again.
- A new version is downloaded directly to the main directory.
- If the GitHub API provides SHA-256, the hash is checked before downloading; if an existing versioned file has a different hash, the new file is downloaded through the staging directory and replaces the old file only after verification.
- `.aria2` control files are used to resume interrupted downloads.

### Files without a version in the filename

Examples: `OllamaSetup.exe`, `Keet.msix`, `Element Setup.exe`.

By default, HTTP(S) downloads without a published SHA-256 checksum are updated directly in the main download directory using `--conditional-get=true`, `--remote-time=true`, `--allow-overwrite=true`, `--auto-file-renaming=false` and `--continue=false`. Aria2 sends `If-Modified-Since` based on the local modification time. A server supporting conditional requests can return HTTP 304 without transferring the file. Otherwise the file may be downloaded again. No staging directory is needed for a successful direct update. Native `.aria2` control files are still used to resume interrupted downloads; conditional GET is disabled for incomplete local files. A failed modified file without a control file is moved to quarantine when possible.

**Warning:** direct updates are not atomic. A network failure, invalid response or forced termination during overwrite can destroy the previous valid copy. Timestamp-based checks also cannot guarantee that equal timestamps mean equal content. To retain the previous staged SHA-256 comparison and atomic replacement, set `"conditional_get": false` in the plugin's existing `aria2` object. `conditional-get` is an equivalent spelling. Existing plugins with an explicit `false` retain that policy; remove the setting or change it to `true` to enable direct updates.

Staging is retained when conditional updates are disabled, a published checksum is available (unless the local hash already matches), the protocol or file type does not support this mode, or an old staged partial download needs to be resumed. Conditional GET is disabled in staging, where the completed download is compared by SHA-256 and replaces the main file only after successful validation. The existing copy remains protected in staged mode. Versioned files keep the existing download and cleanup logic.

See [aria2 conditional GET](https://aria2.github.io/manual/en/html/aria2c.html#cmdoption-conditional-get).

### Content validation

- For `.msi` files, the OLE/CFB container signature is checked.
- HTML documents returned instead of downloadable artifacts are rejected.
- Invalid completed files are moved to `.autodownload-stage/.invalid/`.
- For GitHub Releases, SHA-256 is checked after downloading if a `digest` is available; files with mismatched hashes are rejected.

**Limitation:** MSI signature and HTML checks are not a substitute for cryptographic verification of all file types. If the server does not publish a SHA-256 hash, the script cannot guarantee the authenticity of an arbitrary EXE or ZIP file.

## Cleanup of older versions

After a successful download, the script removes older **completed** versions matching the applicable `rules`. Filename families are considered during comparison to keep different variants and architectures separate. Recognized trailing build date/hash pairs are automatically ignored during version comparison. Files with equal versions are retained. The plugin `rules` must still match these filenames.

Manual cleanup:

```bash
./autodownload.py --clear
./autodownload.py --clear farmanager
./autodownload.py --clear farmanager blender
./autodownload.py --clear farmanager --clear blender
```

Without names, `--clear` uses all plugin rules. If at least one name is supplied, only the selected plugin rules are used, even when the option is repeated. The `.json` suffix is optional. If any explicitly selected plugin cannot be loaded, cleanup is aborted with a nonzero exit status. Files are selected by `rules`, not download history: overlapping rules can match the same files.

The current implementation considers only files directly inside the main download directory. `.aria2` files, `.lock` markers, files locked by another process, incomplete downloads, files with no identifiable version, and the contents of `.autodownload-stage/` are not removed. If a download fails, previous files are not cleaned up as a result of that download.

Before using `--clear` for the first time, review the current `rules` in the plugins and back up the directory if it contains important files.

## Logs and errors

`INFO`, `WARN`, `ERROR`, and `DEBUG` messages, including `aria2c` output, are written to the console and, only when file logging is enabled, to the log. Potentially sensitive values of certain URL parameters are masked in both modes.

- When running multiple plugins, execution continues if one plugin fails; the overall download run exits with a nonzero status if errors are recorded.
- An empty or unresolvable discovery result is recorded as an error for the corresponding plugin.
- Staged updates preserve the previous valid copy on download failure. Direct conditional updates do not provide this guarantee.
- When troubleshooting downloads, run the relevant plugin separately with `--debug --log` and inspect its log.

```bash
./autodownload.py --run ollama --debug --log
./autodownload.py --help
```

## Limitations

- `type: 3` traversal works with ordinary HTML links but does not execute page JavaScript.
- The availability of checksums in GitHub release assets depends on the data published by GitHub; if no `digest` is available, the normal download policy applies.
- New version detection depends on source links, plugin rules, and sorting; third-party JSON manifests may be updated with a delay.
- The script is not a general-purpose browser and does not bypass CAPTCHA or other interactive anti-bot protection.
- All paths and limitations should be checked against the installed `autodownload.py` version; the built-in `--help` describes the options of the current instance.
