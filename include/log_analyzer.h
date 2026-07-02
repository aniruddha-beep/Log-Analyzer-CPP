#ifndef LOG_ANALYZER_H
#define LOG_ANALYZER_H

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <stdexcept>
#include "parser_strategy.h"

// Base custom exception for the log analyzer.
class LogAnalyzerException : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Exception thrown when a target log file cannot be located.
class FileNotFoundException : public LogAnalyzerException {
public:
    explicit FileNotFoundException(const std::string& filepath)
        : LogAnalyzerException("Log file not found: '" + filepath + "'") {}
};

// Exception thrown when the report file cannot be written.
class ExportException : public LogAnalyzerException {
public:
    explicit ExportException(const std::string& filepath)
        : LogAnalyzerException("Failed to export results: could not write to '" + filepath + "'") {}
};

class LogAnalyzer {
public:
    // Constructor. Takes ownership of the LogParserStrategy via unique_ptr.
    LogAnalyzer(std::string log_file, std::unique_ptr<LogParserStrategy> strategy, int threshold = 3);

    // Reads the log file and extracts events matching the injected strategy.
    // Throws FileNotFoundException if the log file doesn't exist.
    void analyze();

    // Monitors the log file in real time (tails new lines).
    // Throws FileNotFoundException if the file cannot be opened.
    void monitorLive();

    // Exports analysis results as JSON to the output path.
    // Throws ExportException if the path is unwritable.
    void exportToJson(const std::string& output_file) const;

    // Returns a list of suspicious IPs and their counts, sorted in descending order.
    std::vector<std::pair<std::string, int>> getSuspiciousIps() const;

    // Accessors for metrics and stats.
    size_t getMatchedEventCount() const { return matched_events_.size(); }
    const std::map<std::string, int>& getIpCounts() const { return ip_counts_; }

private:
    // Process a single log line using the injected strategy.
    void processLine(std::string_view line);
    
    // Safely escapes characters for valid JSON encoding.
    static std::string jsonEscape(std::string_view s);

    std::string log_file_;
    std::unique_ptr<LogParserStrategy> strategy_;
    int threshold_;
    std::vector<std::string> matched_events_;
    std::map<std::string, int> ip_counts_;
};

#endif // LOG_ANALYZER_H
