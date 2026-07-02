#include "argument_parser.h"
#include "parser_strategy.h"
#include "log_analyzer.h"
#include <iostream>
#include <fstream>
#include <filesystem>
#include <memory>
#include <vector>

int g_tests_run = 0;
int g_tests_failed = 0;

#define ASSERT_TRUE(expr) \
    do { \
        g_tests_run++; \
        if (!(expr)) { \
            std::cerr << "  [FAIL] Assertion failed: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; \
            g_tests_failed++; \
        } \
    } while (0)

#define ASSERT_FALSE(expr) ASSERT_TRUE(!(expr))
#define ASSERT_EQUAL(val1, val2) ASSERT_TRUE((val1) == (val2))

void testArgumentParser() {
    std::cout << "Running testArgumentParser...\n";

    // Test Case 1: Minimal valid args
    {
        char* argv[] = { (char*)"log_analyzer", (char*)"some_file.log" };
        ArgumentParser parser(2, argv);
        ASSERT_TRUE(parser.parse());
        ASSERT_EQUAL(parser.getArgs().file, "some_file.log");
        ASSERT_EQUAL(parser.getArgs().threshold, 3);
        ASSERT_FALSE(parser.getArgs().live);
        ASSERT_FALSE(parser.getArgs().parse_accepted);
    }

    // Test Case 2: Custom threshold and live flag
    {
        char* argv[] = { (char*)"log_analyzer", (char*)"some_file.log", (char*)"-t", (char*)"10", (char*)"--live" };
        ArgumentParser parser(5, argv);
        ASSERT_TRUE(parser.parse());
        ASSERT_EQUAL(parser.getArgs().file, "some_file.log");
        ASSERT_EQUAL(parser.getArgs().threshold, 10);
        ASSERT_TRUE(parser.getArgs().live);
    }

    // Test Case 3: Invalid threshold value
    {
        char* argv[] = { (char*)"log_analyzer", (char*)"some_file.log", (char*)"-t", (char*)"abc" };
        ArgumentParser parser(4, argv);
        ASSERT_FALSE(parser.parse());
        ASSERT_FALSE(parser.getErrorMessage().empty());
    }

    // Test Case 4: Missing threshold value
    {
        char* argv[] = { (char*)"log_analyzer", (char*)"some_file.log", (char*)"-t" };
        ArgumentParser parser(3, argv);
        ASSERT_FALSE(parser.parse());
        ASSERT_FALSE(parser.getErrorMessage().empty());
    }

    // Test Case 5: Scan accepted flag
    {
        char* argv[] = { (char*)"log_analyzer", (char*)"some_file.log", (char*)"--accepted" };
        ArgumentParser parser(3, argv);
        ASSERT_TRUE(parser.parse());
        ASSERT_TRUE(parser.getArgs().parse_accepted);
    }
}

void testParserStrategies() {
    std::cout << "Running testParserStrategies...\n";

    SSHFailedPasswordParser failed_parser;
    SSHAcceptedPasswordParser accepted_parser;
    std::string ip;

    // Test Failed Password Parser
    ASSERT_TRUE(failed_parser.parse("Failed password for invalid user admin from 192.168.1.10 port 22 ssh2", ip));
    ASSERT_EQUAL(ip, "192.168.1.10");

    ip.clear();
    ASSERT_FALSE(failed_parser.parse("Accepted password for user from 192.168.1.12 port 22 ssh2", ip));

    // Test Accepted Password Parser
    ip.clear();
    ASSERT_TRUE(accepted_parser.parse("Accepted password for user from 192.168.1.12 port 22 ssh2", ip));
    ASSERT_EQUAL(ip, "192.168.1.12");

    ip.clear();
    ASSERT_FALSE(accepted_parser.parse("Failed password for invalid user admin from 192.168.1.10 port 22 ssh2", ip));
}

void testLogAnalyzer() {
    std::cout << "Running testLogAnalyzer...\n";

    std::string test_log_filename = "temp_test_auth.log";

    // Write a temporary log file
    {
        std::ofstream test_file(test_log_filename);
        test_file << "Failed password for admin from 10.0.0.1 port 22 ssh2\n";
        test_file << "Failed password for admin from 10.0.0.1 port 22 ssh2\n";
        test_file << "Failed password for admin from 10.0.0.2 port 22 ssh2\n";
        test_file << "Accepted password for user from 10.0.0.3 port 22 ssh2\n";
        test_file << "Some other random log line\n";
    }

    // Run analyzer with FailedPassword strategy, threshold 2
    {
        LogAnalyzer analyzer(test_log_filename, std::make_unique<SSHFailedPasswordParser>(), 2);
        analyzer.analyze();

        ASSERT_EQUAL(analyzer.getMatchedEventCount(), 3);
        
        auto ip_counts = analyzer.getIpCounts();
        ASSERT_EQUAL(ip_counts.at("10.0.0.1"), 2);
        ASSERT_EQUAL(ip_counts.at("10.0.0.2"), 1);
        ASSERT_EQUAL(ip_counts.count("10.0.0.3"), 0);

        auto suspicious = analyzer.getSuspiciousIps();
        ASSERT_EQUAL(suspicious.size(), 1);
        ASSERT_EQUAL(suspicious[0].first, "10.0.0.1");
        ASSERT_EQUAL(suspicious[0].second, 2);
    }

    // Run analyzer with AcceptedPassword strategy, threshold 1
    {
        LogAnalyzer analyzer(test_log_filename, std::make_unique<SSHAcceptedPasswordParser>(), 1);
        analyzer.analyze();

        ASSERT_EQUAL(analyzer.getMatchedEventCount(), 1);

        auto ip_counts = analyzer.getIpCounts();
        ASSERT_EQUAL(ip_counts.at("10.0.0.3"), 1);

        auto suspicious = analyzer.getSuspiciousIps();
        ASSERT_EQUAL(suspicious.size(), 1);
        ASSERT_EQUAL(suspicious[0].first, "10.0.0.3");
        ASSERT_EQUAL(suspicious[0].second, 1);
    }

    // Clean up
    std::filesystem::remove(test_log_filename);
}

int main() {
    std::cout << "=======================================\n";
    std::cout << "Starting Log Analyzer Unit Tests\n";
    std::cout << "=======================================\n";

    testArgumentParser();
    testParserStrategies();
    testLogAnalyzer();

    std::cout << "=======================================\n";
    std::cout << "Test Summary: " << g_tests_run << " assertions checked.\n";
    if (g_tests_failed == 0) {
        std::cout << "[SUCCESS] All tests passed successfully!\n";
        return 0;
    } else {
        std::cout << "[FAILURE] " << g_tests_failed << " tests failed!\n";
        return 1;
    }
}
