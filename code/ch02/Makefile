CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2
TARGET  := peek_vmlinux_btf

.PHONY: all run clean

all: $(TARGET)

$(TARGET): peek_vmlinux_btf.c
	$(CC) $(CFLAGS) -o $@ $<

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
