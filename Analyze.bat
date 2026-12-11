@echo off
rem Double-click to pick a capture file, or drag a .pcap/.pcapng onto this file. The dashboard opens when done.
cd /d "%~dp0"
python pcap_analyzer.py %*
pause
