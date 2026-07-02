# AKE Security Toolkit

AKE Security Toolkit is a professional defensive security toolkit for auditing web applications, DNS, IP information, and password strength. It is built with Python and designed to run on Windows, Linux, and Termux.

## Features

- HTTP security scanning with header and cookie analysis
- Defensive password strength analyzer with entropy and suggestions
- Hash generation and comparison for text and files
- DNS lookup support for A, AAAA, MX, TXT, NS, CNAME, SOA, and reverse DNS
- IP information lookup with hostname resolution and geolocation
- Rich terminal UI with panels, tables, and progress spinners
- Automatic logging and report export in JSON and TXT formats

## Installation

```bash
python -m pip install -r requirements.txt
```

## Requirements

- Python 3.9+
- requests
- dnspython
- rich
- pyfiglet

## Usage

```bash
python ake.py
```

Use the interactive menu to select the scanning module and follow the prompts.

## Project Structure

- `ake.py` - Main application launcher
- `banner.py` - Application banner and metadata
- `logger.py` - File-based logging
- `report.py` - JSON and TXT report export
- `modules/` - Toolkit modules
  - `http_scanner.py`
  - `hash_tools.py`
  - `password_analyzer.py`
  - `dns_lookup.py`
  - `ip_info.py`
  - `utils.py`

## Screenshots

![Screenshot Placeholder](screenshots/placeholder.png)

## Roadmap

- Add secure file scanning modules
- Add additional passive reconnaissance tools
- Add configurable report templates

## License

This project is licensed under the MIT License.
