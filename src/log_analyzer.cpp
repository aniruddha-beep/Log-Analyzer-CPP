#include "log_analyzer.h"
#include <fstream>
#include <iostream>
#include <algorithm>
#include <iomanip>
#include <thread>
#include <chrono>
#include <filesystem>

LogAnalyzer::LogAnalyzer(std::string log_file, std::unique_ptr<LogParserStrategy> strategy, int threshold)
    : log_file_(std::move(log_file)), strategy_(std::move(strategy)), threshold_(threshold) {}

void LogAnalyzer::analyze() {
    if (!std::filesystem::exists(log_file_)) {
        throw FileNotFoundException(log_file_);
    }

    std::ifstream file(log_file_);
    if (!file.is_open()) {
        throw FileNotFoundException(log_file_);
    }

    std::string line;
    while (std::getline(file, line)) {
        processLine(line);
    }
}

void LogAnalyzer::processLine(std::string_view line) {
    std::string ip;
    if (strategy_ && strategy_->parse(line, ip)) {
        matched_events_.emplace_back(line);
        ip_counts_[ip]++;
    }
}

std::vector<std::pair<std::string, int>> LogAnalyzer::getSuspiciousIps() const {
    std::vector<std::pair<std::string, int>> suspicious;
    for (const auto& [ip, count] : ip_counts_) {
        if (count >= threshold_) {
            suspicious.emplace_back(ip, count);
        }
    }
    std::sort(suspicious.begin(), suspicious.end(),
              [](const auto& a, const auto& b) {
                  if (a.second != b.second) return a.second > b.second;
                  return a.first < b.first;
              });
    return suspicious;
}

void LogAnalyzer::monitorLive() {
    if (!std::filesystem::exists(log_file_)) {
        throw FileNotFoundException(log_file_);
    }

    std::cout << "[INFO] Monitoring '" << log_file_
              << "' for [" << strategy_->getEventName() << "] in real-time. Press Ctrl+C to stop.\n\n";

    std::ifstream file(log_file_);
    if (!file.is_open()) {
        throw FileNotFoundException(log_file_);
    }

    // Seek to end of file
    file.seekg(0, std::ios::end);

    std::string line;
    while (true) {
        if (std::getline(file, line)) {
            std::string ip;
            if (strategy_->parse(line, ip)) {
                ip_counts_[ip]++;
                int count = ip_counts_[ip];
                std::cout << "[LIVE] " << ip << " -> " << count << " matches\n";
                if (count >= threshold_) {
                    std::cout << "[ALERT] Event threshold exceeded for IP: " << ip << "\n";
                }
            }
        } else {
            file.clear();
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
}

void LogAnalyzer::exportToJson(const std::string& output_file) const {
    std::ofstream out(output_file);
    if (!out.is_open()) {
        throw ExportException(output_file);
    }

    auto suspicious = getSuspiciousIps();

    out << "{\n";
    out << "    \"analysis_metadata\": {\n";
    out << "        \"source_file\": \"" << jsonEscape(log_file_) << "\",\n";
    out << "        \"threshold_used\": " << threshold_ << ",\n";
    out << "        \"event_type_audited\": \"" << jsonEscape(strategy_->getEventName()) << "\",\n";
    out << "        \"total_matched_events\": " << matched_events_.size() << ",\n";
    out << "        \"total_suspicious_ips\": " << suspicious.size() << "\n";
    out << "    },\n";
    out << "    \"suspicious_ips\": {";
    for (size_t i = 0; i < suspicious.size(); ++i) {
        out << "\n        \"" << jsonEscape(suspicious[i].first)
            << "\": " << suspicious[i].second;
        if (i + 1 < suspicious.size()) out << ",";
    }
    if (!suspicious.empty()) out << "\n    ";
    out << "}\n";
    out << "}\n";
}

std::string LogAnalyzer::jsonEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            default: out += c;
        }
    }
    return out;
}
