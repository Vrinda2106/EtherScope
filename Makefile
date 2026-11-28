CC = clang
CFLAGS = -Wall -Wextra -std=c11 -O2 -Iinclude
LDLIBS = -lpcap

TARGET = etherscope
DEBUG_TARGET = etherscope_debug

SOURCES = src/main.c src/ethernet.c src/protocols.c
HEADERS = include/ethernet.h include/protocols.h

.PHONY: all clean sample test report dashboard benchmark debug sanitize

all: $(TARGET)

$(TARGET): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) $(SOURCES) -o $(TARGET) $(LDLIBS)

sample:
	python3 scripts/generate_pcap.py
	python3 scripts/generate_tcp.py

test: $(TARGET) sample
	python3 tests/test_etherscope.py

report: $(TARGET) sample
	python3 scripts/report.py sample_pcaps/test.pcap

dashboard: report
	python3 scripts/dashboard.py

benchmark: $(TARGET) sample
	python3 scripts/generate_benchmark.py
	python3 scripts/benchmark.py

debug: $(DEBUG_TARGET)

$(DEBUG_TARGET): $(SOURCES) $(HEADERS)
	$(CC) -Wall -Wextra -std=c11 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude $(SOURCES) -o $(DEBUG_TARGET) $(LDLIBS)

sanitize: debug sample
	./$(DEBUG_TARGET) --read sample_pcaps/test.pcap
	./$(DEBUG_TARGET) --read sample_pcaps/tcp_test.pcap

clean:
	rm -f $(TARGET) $(DEBUG_TARGET)
