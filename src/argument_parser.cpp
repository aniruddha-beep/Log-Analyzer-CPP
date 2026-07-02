#include "argument_parser.h"
#include <iostream>
#include <vector>
#include <string>
#include <stdexcept>

ArgumentParser::ArgumentParser(int argc, char* argv[])
    : argc_(argc), argv_(argv) {}

bool ArgumentParser::parse() {
    std::vector<std::string> tokens(argv_ + 1, argv_ + argc_);
    bool have_file = false;

    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string& tok = tokens[i];
        if (tok == "-h" || tok == "--help") {
            printUsage();
            return false;
        } else if (tok == "-t" || tok == "--threshold") {
            if (i + 1 >= tokens.size()) {
                error_msg_ = "Error: " + tok + " requires a value.";
                return false;
            }
            try {
                int val = std::stoi(tokens[++i]);
                if (val < 1) {
                    error_msg_ = "Error: threshold must be at least 1.";
                    return false;
                }
                args_.threshold = val;
            } catch (const std::exception&) {
                error_msg_ = "Error: invalid integer value for threshold '" + tokens[i] + "'.";
                return false;
            }
        } else if (tok == "-o" || tok == "--output") {
            if (i + 1 >= tokens.size()) {
                error_msg_ = "Error: " + tok + " requires a value.";
                return false;
            }
            args_.output = tokens[++i];
        } else if (tok == "--live") {
            args_.live = true;
        } else if (tok == "--accepted") {
            args_.parse_accepted = true;
        } else if (!tok.empty() && tok[0] == '-') {
            error_msg_ = "Error: unrecognized argument '" + tok + "'";
            return false;
        } else {
            if (have_file) {
                error_msg_ = "Error: unexpected positional argument '" + tok + "'";
                return false;
            }
            args_.file = tok;
            have_file = true;
        }
    }

    if (!have_file) {
        error_msg_ = "Error: the following arguments are required: file";
        return false;
    }
    return true;
}

void ArgumentParser::printUsage() const {
    std::cout << "Log Analyzer - Professional C++ security log analysis utility.\n\n"
              << "Usage: " << argv_[0] << " <file> [options]\n\n"
              << "Positional arguments:\n"
              << "  file                  Path to the log file (e.g., auth.log)\n\n"
              << "Options:\n"
              << "  -t, --threshold N     Failure threshold to flag an IP as suspicious (default: 3)\n"
              << "  -o, --output PATH     Optional path to export results as a JSON report\n"
              << "  --live                Enable real-time log tailing and live reporting\n"
              << "  --accepted            Audit successful logins (Accepted password) instead of failed ones\n"
              << "  -h, --help            Show this help message and exit\n";
}
