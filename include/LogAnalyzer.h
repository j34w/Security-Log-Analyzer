#ifndef LOG_ANALYZER_H
#define LOG_ANALYZER_H

#include <string>
#include <vector>
#include <unordered_map>

// Structure representing a single log entry
struct LogEntry {
    std::string timestamp;
    std::string ipAddress;
    std::string eventType; // e.g., LOGIN_FAILED, LOGIN_SUCCESS, ACCESS_DENIED
    std::string username;
};

class LogAnalyzer {
private:
    std::vector<LogEntry> logs;
    std::unordered_map<std::string, int> failedAttemptsByIP;
    int bruteForceThreshold;

    // Helper function to parse a single log line
    LogEntry parseLine(const std::string& line);

public:
    explicit LogAnalyzer(int threshold = 3);
    
    // Load and parse log entries from a file
    bool loadLogsFromFile(const std::string& filePath);
    
    // Analyze loaded logs to detect potential threats
    void analyze();
    
    // Print audit report to console and save to an output file
    void generateReport(const std::string& outputFilePath) const;
};

#endif // LOG_ANALYZER_H
