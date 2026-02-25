CC=gcc
CFLAGS=-std=c99 -Wall -Wextra -pedantic
TARGET=myELF

all: $(TARGET)

$(TARGET): myELF.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)

.PHONY: all clean
