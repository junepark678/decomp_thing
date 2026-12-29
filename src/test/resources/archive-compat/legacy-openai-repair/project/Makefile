CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude
TARGET ?= build/reconstructed
SOURCES := src/main.c src/modules/reconstructed.c

all: $(TARGET)

$(TARGET): $(SOURCES) include/modules/reconstructed.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(SOURCES) -o $@
