#ifndef ARGUMENT_PARSER_H
#define ARGUMENT_PARSER_H

#include <string>

// Structure to store parsed CLI arguments.
struct Arguments {
    std::string file;
    int threshold = 3;
    std::string output;
    bool live = false;
    bool parse_accepted = false; // Option to scan for accepted password attempts instead of failed
};

// Parser class to process and validate command-line arguments.
class ArgumentParser {
public:
    ArgumentParser(int argc, char* argv[]);

    // Parses the command line arguments. Returns false if execution should stop (e.g. error or help printed).
    bool parse();

    // Gets the parsed arguments.
    const Arguments& getArgs() const { return args_; }

    // Gets the error message if parsing failed.
    const std::string& getErrorMessage() const { return error_msg_; }

    // Prints usage information to standard output.
    void printUsage() const;

private:
    int argc_;
    char** argv_;
    Arguments args_;
    std::string error_msg_;
};

#endif // ARGUMENT_PARSER_H
