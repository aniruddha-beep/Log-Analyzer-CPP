#include "argument_parser.h"
#include "log_analyzer.h"
#include "parser_strategy.h"
#include <iostream>
#include <memory>
#include <iomanip>

int main(int argc, char* argv[]) {
    ArgumentParser parser(argc, argv);
    if (!parser.parse()) {
        if (!parser.getErrorMessage().empty()) {
            std::cerr << parser.getErrorMessage() << "\n\n";
            parser.printUsage();
            return 1;
        }
        return 0; // Clean exit if help was requested and printed
    }

    const auto& args = parser.getArgs();

    // Select the parser strategy dynamically (Strategy Pattern)
    std::unique_ptr<LogParserStrategy> strategy;
    if (args.parse_accepted) {
        strategy = std::make_unique<SSHAcceptedPasswordParser>();
    } else {
        strategy = std::make_unique<SSHFailedPasswordParser>();
    }

    try {
        LogAnalyzer analyzer(args.file, std::move(strategy), args.threshold);

        if (args.live) {
            analyzer.monitorLive();
            return 0;
        }

        analyzer.analyze();

        auto suspicious = analyzer.getSuspiciousIps();

        if (!suspicious.empty()) {
            std::cout << "\nSUSPICIOUS IP ADDRESSES DETECTED (Threshold: " << args.threshold << ")\n";
            for (const auto& [ip, count] : suspicious) {
                std::cout << "IP: " << std::left << std::setw(15) << ip
                          << " | Matched Attempts: " << count << "\n";
            }
            std::cout << "\n";
        } else {
            std::cout << "\nNo suspicious IP addresses detected above threshold of " << args.threshold << ".\n\n";
        }

        if (!args.output.empty()) {
            analyzer.exportToJson(args.output);
            std::cout << "Successfully exported JSON report to: " << args.output << "\n";
        }

    } catch (const LogAnalyzerException& ex) {
        std::cerr << "Log Analyzer Error: " << ex.what() << "\n";
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Unexpected Error: " << ex.what() << "\n";
        return 2;
    }

    return 0;
}
