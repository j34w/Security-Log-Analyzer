#include "../include/LogAnalyzer.h"
#include <fstream>
#include <sstream>
#include <iostream>

LogAnalyzer::LogAnalyzer(int threshold) : bruteForceThreshold(threshold) {}

LogEntry LogAnalyzer::parseLine(const std::string& line) {
    LogEntry entry;
    std::istringstream iss(line);
    // Expected format: [2026-12-01_09:30:00] 192.168.1.10 LOGIN_FAILED admin
    iss >> entry.timestamp >> entry.ipAddress >> entry.eventType >> entry.username;
    return entry;
}

bool LogAnalyzer::loadLogsFromFile(const std::string& filePath) {
    std::ifstream file(filePath);
    if (!file.is_open()) {
        std::cerr << "[Error] Could not open file: " << filePath << "\n";
        return false;
    }

    std::string line;
    while (std::getline(file, line)) {
        if (!line.empty()) {
            logs.push_back(parseLine(line));
        }
    }
    file.close();
    return true;
}

void LogAnalyzer::analyze() {
    failedAttemptsByIP.clear();
    for (const auto& entry : logs) {
        if (entry.eventType == "LOGIN_FAILED") {
            failedAttemptsByIP[entry.ipAddress]++;
        }
    }
}

void LogAnalyzer::generateReport(const std::string& outputFilePath) const {
    std::ofstream outFile(outputFilePath);
    
    std::cout << "\n================ SECURITY AUDIT REPORT ================\n";
    std::cout << "Total Logs Processed: " << logs.size() << "\n";
    std::cout << "Brute-Force Threshold: " << bruteForceThreshold << " failed attempts\n";
    std::cout << "-------------------------------------------------------\n";

    if (outFile.is_open()) {
        outFile << "================ SECURITY AUDIT REPORT ================\n";
        outFile << "Total Logs Processed: " << logs.size() << "\n";
        outFile << "Brute-Force Threshold: " << bruteForceThreshold << " failed attempts\n";
        outFile << "-------------------------------------------------------\n";
    }

    bool threatsFound = false;
    for (const auto& pair : failedAttemptsByIP) {
        if (pair.second >= bruteForceThreshold) {
            threatsFound = true;
            std::string alert = "[ALERT] Suspicious IP: " + pair.first + 
                                " | Failed Attempts: " + std::to_string(pair.second);
            
            std::cout << alert << "\n";
            if (outFile.is_open()) {
                outFile << alert << "\n";
            }
        }
    }

    if (!threatsFound) {
        std::cout << "[OK] No brute-force threats detected.\n";
        if (outFile.is_open()) {
            outFile << "[OK] No brute-force threats detected.\n";
        }
    }
    std::cout << "=======================================================\n";
    
    if (outFile.is_open()) {
        outFile << "=======================================================\n";
        outFile.close();
        std::cout << "\n[Info] Report saved successfully to: " << outputFilePath << "\n";
    }
}
