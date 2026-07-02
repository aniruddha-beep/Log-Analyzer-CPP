#ifndef PARSER_STRATEGY_H
#define PARSER_STRATEGY_H

#include <string>
#include <string_view>
#include <regex>

// Base strategy class for line-by-line log parsing.
class LogParserStrategy {
public:
    virtual ~LogParserStrategy() = default;
    
    // Parses a single line, extracts the IP address if matched, and returns true.
    virtual bool parse(std::string_view line, std::string& ip) const = 0;
    
    // Returns the name/description of the event being matched.
    virtual std::string_view getEventName() const = 0;
};

// Strategy to match failed login attempts and extract IP.
class SSHFailedPasswordParser : public LogParserStrategy {
public:
    SSHFailedPasswordParser() : ip_pattern_(R"(\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)") {}

    bool parse(std::string_view line, std::string& ip) const override {
        if (line.find("Failed password") != std::string_view::npos) {
            std::match_results<std::string_view::const_iterator> match;
            if (std::regex_search(line.begin(), line.end(), match, ip_pattern_)) {
                ip = match.str();
                return true;
            }
        }
        return false;
    }

    std::string_view getEventName() const override {
        return "Failed password";
    }

private:
    std::regex ip_pattern_;
};

// Strategy to match successful login attempts and extract IP.
class SSHAcceptedPasswordParser : public LogParserStrategy {
public:
    SSHAcceptedPasswordParser() : ip_pattern_(R"(\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)") {}

    bool parse(std::string_view line, std::string& ip) const override {
        if (line.find("Accepted password") != std::string_view::npos) {
            std::match_results<std::string_view::const_iterator> match;
            if (std::regex_search(line.begin(), line.end(), match, ip_pattern_)) {
                ip = match.str();
                return true;
            }
        }
        return false;
    }

    std::string_view getEventName() const override {
        return "Accepted password";
    }

private:
    std::regex ip_pattern_;
};

#endif // PARSER_STRATEGY_H
