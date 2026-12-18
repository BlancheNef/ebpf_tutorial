CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2
TARGET  := survey_territory

.PHONY: all run clean

all: $(TARGET)

$(TARGET): survey_territory.c
	$(CC) $(CFLAGS) -o $@ $<

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
