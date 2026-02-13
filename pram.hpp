#include <iostream>
#include <math.h>
#include <cmath>
#include <cinttypes>
#include <cstdio>
#include <vector>
#include <fstream>

// custom struct for cost
struct cost {
  std::uint64_t n_bits;   // bits transmitted
  std::uint64_t n_rounds; // rounds of communication
};

// printing helper
inline std::ostream &operator<<(std::ostream &os, cost c) {
  os << "n_bits:\t\t" << c.n_bits << "\nn_rounds:\t" << c.n_rounds;
  return os;
};

// parallel composition
constexpr cost operator+(cost x, cost y) {
  return {
    .n_bits = x.n_bits + y.n_bits,
    .n_rounds = std::max(x.n_rounds, y.n_rounds)
  };
};

constexpr cost& operator+=(cost& lhs, const cost& rhs) {
  lhs.n_bits += rhs.n_bits;
  lhs.n_rounds = std::max(lhs.n_rounds, rhs.n_rounds);
  return lhs;
}

// sequential composition
constexpr cost operator|(cost x, cost y) {
  return {
    .n_bits = x.n_bits + y.n_bits,
    .n_rounds = x.n_rounds + y.n_rounds
  };
}

constexpr cost& operator|=(cost& lhs, const cost& rhs) {
  lhs.n_bits += rhs.n_bits;
  lhs.n_rounds += rhs.n_rounds;
  return lhs;
}

// repeated sequential composition
constexpr cost operator*(cost x, std::size_t s) {
  return {
    .n_bits = s * x.n_bits,
    .n_rounds = s * x.n_rounds
  };
}

constexpr cost operator*=(cost& lhs, std::size_t s) {
  lhs = lhs*s;
  return lhs;
}

// repeated parallel composition
constexpr cost operator^(cost x, std::size_t s) {
  return {
    .n_bits = s * x.n_bits, 
    .n_rounds = x.n_rounds,
  };
}

constexpr cost& operator^=(cost& lhs, std::size_t s) {
  lhs = lhs ^ s;
  return lhs;
}

// MPC protocol that converts XOR secret shares into additive shares
// s0 holds x0 and s1 holds x1 of n bits while a trusted Dealer provides randomness
// at the end of the protocol, s0 and s1 hold additive shares of [x0 XOR x1]
cost convertShare(size_t n);

// size of a logical address
size_t logicalAddressSize(size_t n);

size_t querySize(size_t n, size_t w);

// cost for multiplying a single bit, b, with a string of size n
cost multiplyBitWithString(size_t n);

// cost for secure shuffle for three parties 
cost secShuffle(std::uint64_t n, size_t w);

// output x = y
cost equality(size_t n);

// takes in a bit b, two values, x, y and outputs x if b = 1, y if b = 0
// x and y are of size n bits
cost mux(size_t n);

// takes in a bit b, two values, x, y and switch the order of x and y if b = 1
// x and y are of size n bits
cost swap(size_t n); 

cost partition(size_t n, size_t w);

cost sort(size_t n, size_t w, size_t ind);

// average bit size of an address
size_t avgAddressSize(size_t n);

// average size of a time stamp when there are n things in storage
size_t avgTimeStampSize(size_t n);

// the cost to read and update the base case position map
cost scan(size_t n, size_t w, size_t p);

// bits transmitted to initialize the ORAM
cost initialize(size_t n, size_t w, size_t p, size_t l);

// bits transmitted to initialize the schedule
// called as a subroutine by initialize
cost makeSchedule(std::uint64_t n, size_t w, size_t p);

// bits transmitted while reading the schedule
cost readSchedule(size_t n,size_t p);

// bits transmitted while reading values from storage
cost readValue(size_t n, size_t w, size_t p);

cost shuffleWrite(size_t n, size_t w, size_t p);

//bits and rounds required for flushing ORAM
cost flush(size_t n, size_t w, size_t p, size_t l);

cost reshare(size_t p, size_t w, size_t n, size_t l);

// replaces duplicate queries with a dummy query
cost dedup(size_t n, size_t w, size_t p, size_t l);

// bits transmitted in access
cost access(size_t n, size_t w, size_t p, size_t l);

// In preprocessing, dealer deals pseudorandom triple; this costs 1 bit.
// In online phase, parties exchange shares.
constexpr cost AND = {
  .n_bits = 3,
  .n_rounds = 1,
};

constexpr cost FREE = {
  .n_bits = 0,
  .n_rounds = 0,
};

// computing XOR requires no communication
constexpr cost XOR = FREE;

// cost to shuffle array of n w-sized words
cost shuffle(size_t n, size_t w);

// main entrance
cost go(size_t w, size_t n, size_t m, size_t t);

