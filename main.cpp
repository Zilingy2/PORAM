#include "pram.hpp"

int main(int argc, char** argv) {
    if (argc < 5) {
      std::cerr << "USAGE:\n" 
        << argv[0] << " <log word size> <log memory size> <log num processors> <log number accesses>\n";
      std::cerr << "OUTPUT:\n" 
        << " <word size>\t<memory size>\t<num processors>\t<number accesses>\t<bits per query>\t<rounds per query>\n";
      std::exit(1);
    }
  
    size_t lgw = atoi(argv[1]);
    size_t lgn = atoi(argv[2]);
    size_t lgm = atoi(argv[3]);
    size_t lgt = atoi(argv[4]);
    size_t w = 1 << lgw;
    size_t n = 1 << lgn;
    size_t m = 1 << lgm;
    size_t t = 1 << lgt;
  
    int num_steps = t/m;
  
    const auto totalCost = go(w, n, m, t);
    std::cout << totalCost << '\n';
    cost costPerAccess = {
      .n_bits = totalCost.n_bits / t,
      .n_rounds = totalCost.n_rounds / num_steps,
    };
    std::cout 
      << w << '\t'
      << n << '\t'
      << m << '\t'
      << t << '\t'
      << costPerAccess.n_bits << '\t'
      << costPerAccess.n_rounds << '\n';
    return 0;
  }