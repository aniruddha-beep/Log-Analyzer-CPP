# Log Analyzer (C++)

A modular C++17 log-analyzer tool. Scans an auth log, tallies attempts per IP using dynamic parsing strategies (e.g. failed password attempts or accepted connections), and flags any IP that meets or exceeds a configurable threshold.

## Features

- **Modular Architecture**: Separate header and implementation files for clean code organization.
- **Strategy Design Pattern**: Easily extensible to match different log event formats without modifying core analysis logic (includes strategies for matching both failed and accepted SSH connections).
- **Robust Argument Parsing**: Strong option validation and threshold bounds checks.
- **Unit Tested**: Automated test suite (`test_runner.exe`) checking parsing logic, edge cases, and threshold sorting.
- **Modern C++**: Uses C++17 features such as standard filesystem checks, `std::string_view` for zero-allocation matches, structured bindings, and robust exception propagation.

## Structure

```text
log_analyzer_release/
├── include/
│   ├── argument_parser.h
│   ├── log_analyzer.h
│   └── parser_strategy.h
├── src/
│   ├── argument_parser.cpp
│   ├── log_analyzer.cpp
│   └── main.cpp
├── tests/
│   └── test_runner.cpp
├── Makefile
├── auth.log
└── README.md
```

## Build

Requires a C++17 compiler (g++) and GNU Make (`make` or `mingw32-make`).

### Compile Main Application

```powershell
mingw32-make
```
This produces the executable `log_analyzer.exe`.

### Compile Unit Tests

```powershell
mingw32-make tests
```
This produces the test runner executable `test_runner.exe`.

### Clean Build Artifacts

```powershell
mingw32-make clean
```

## Running the Application

```powershell
.\log_analyzer.exe <file> [-t THRESHOLD] [-o OUTPUT.json] [--live] [--accepted]
```

- `<file>` — path to the log file to analyze (e.g. `auth.log`)
- `-t, --threshold N` — failure threshold to flag an IP (default: 3)
- `-o, --output PATH` — write results as JSON to PATH
- `--live` — tail the file in real time and print alerts as they happen
- `--accepted` — scan for successful (`Accepted password`) logins instead of failed ones
- `-h, --help` — show usage

### Examples

* **Default Analysis (Failed Passwords, threshold 3)**:
  ```powershell
  .\log_analyzer.exe auth.log -t 3 -o report.json
  ```

* **Audit Accepted Passwords (threshold 1)**:
  ```powershell
  .\log_analyzer.exe auth.log -t 1 --accepted
  ```

## Running the Tests

To run the automated suite tests:

```powershell
.\test_runner.exe
```
