# 🛡️ Security Log Analyzer (C++)

A lightweight, fast command-line tool written in C++ designed to parse server authentication logs, analyze access patterns, and detect potential Brute-Force attacks.

## ✨ Features
- **Fast Log Parsing:** Uses C++ Standard Template Library (`std::istringstream`, `std::vector`) for efficient file processing.
- **Threat Detection:** Utilizes `std::unordered_map` ($O(1)$ average lookup time) to track failed login attempts per IP address.
- **Automated Reporting:** Generates both console output and an exported `security_report.txt` audit file.
- **Modular Architecture:** Clean separation between header definitions (`.h`) and implementation (`.cpp`).

## 📁 Project Structure
```text
Security-Log-Analyzer/
├── include/
│   └── LogAnalyzer.h
├── src/
│   ├── LogAnalyzer.cpp
│   └── main.cpp
├── data/
│   └── server.log
├── .gitignore
└── README.md
```

## 🚀 How to Compile and Run

Make sure you have `g++` installed (supporting C++17 or later).

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/Security-Log-Analyzer.git
cd Security-Log-Analyzer

# Compile the project
g++ -std=c++17 src/main.cpp src/LogAnalyzer.cpp -o log_analyzer

# Run the executable
./log_analyzer
```
