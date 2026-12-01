#include "../include/LogAnalyzer.h"
#include <iostream>

int main() {
    std::string inputPath = "data/server.log";
    std::string outputPath = "security_report.txt";
    
    // Set brute-force threshold to 3 failed login attempts
    LogAnalyzer analyzer(3);

    std::cout << "Initializing Security Log Analyzer...\n";
    if (analyzer.loadLogsFromFile(inputPath)) {
        analyzer.analyze();
        analyzer.generateReport(outputPath);
    } else {
        std::cerr << "Failed to initialize analyzer. Check file path.\n";
        return 1;
    }

    return 0;
}
