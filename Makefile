CC = gcc
CFLAGS = -Wall -Wextra -pthread -g

# Detect macOS and set OpenSSL paths
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    # macOS - try homebrew paths
    OPENSSL_PREFIX := $(shell brew --prefix openssl 2>/dev/null || echo /usr/local/opt/openssl)
    CFLAGS += -I$(OPENSSL_PREFIX)/include
    LDFLAGS = -L$(OPENSSL_PREFIX)/lib -lssl -lcrypto
else
    LDFLAGS = -lssl -lcrypto
endif

TARGET = proxy
SOURCES = proxy.c
OBJECTS = $(SOURCES:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(TARGET) $(OBJECTS)
	rm -rf cache/

run: $(TARGET)
	./$(TARGET) 8888

test: $(TARGET)
	./$(TARGET) 8888 60

.PHONY: all clean run test