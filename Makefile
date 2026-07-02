CXX = g++
CXXFLAGS = -std=c++17 -O2 -Wall -Iinclude

SRC_DIR = src
INC_DIR = include
TEST_DIR = tests

APP_SRCS = $(SRC_DIR)/main.cpp $(SRC_DIR)/argument_parser.cpp $(SRC_DIR)/log_analyzer.cpp
APP_OBJS = $(SRC_DIR)/main.o $(SRC_DIR)/argument_parser.o $(SRC_DIR)/log_analyzer.o

TEST_SRCS = $(TEST_DIR)/test_runner.cpp $(SRC_DIR)/argument_parser.cpp $(SRC_DIR)/log_analyzer.cpp
TEST_OBJS = $(TEST_DIR)/test_runner.o $(SRC_DIR)/argument_parser.o $(SRC_DIR)/log_analyzer.o

APP_TARGET = log_analyzer.exe
TEST_TARGET = test_runner.exe

all: $(APP_TARGET)

$(APP_TARGET): $(APP_OBJS)
	$(CXX) $(CXXFLAGS) -o $(APP_TARGET) $(APP_OBJS)

tests: $(TEST_TARGET)

$(TEST_TARGET): $(TEST_OBJS)
	$(CXX) $(CXXFLAGS) -o $(TEST_TARGET) $(TEST_OBJS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(SRC_DIR)/*.o $(TEST_DIR)/*.o $(APP_TARGET) $(TEST_TARGET) report.json

.PHONY: all tests clean
