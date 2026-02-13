main: pram.cpp main.cpp pram.hpp 
	g++ -std=c++2a -Wno-narrowing -g pram.cpp main.cpp -o main

evaluation: pram.cpp pram.hpp evaluation.cpp
	g++ -std=c++2a -Wno-narrowing -g pram.cpp evaluation.cpp -o evaluation
all: main evaluation

.PHONY: clean
clean: 
	rm -f main evaluation
