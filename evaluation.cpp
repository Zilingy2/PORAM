#include "pram.hpp"

cost baseLine(size_t w, size_t n, size_t m)
{
  cost totalCost = FREE;

  // run sort on the list of queries and the array
  totalCost |= sort(m+n, querySize(n, w), logicalAddressSize(n));

  // result a list, l, of length 2p that places a query infront of its corresponding value in the position map

  // use work efficient prefix sum to perform swaps 
  cost swapCost = swap(w);
  cost prefixSwap = {.n_bits = (n+m)* swapCost.n_bits, .n_rounds = (2*ceil(log2(n+m))-2) * swapCost.n_rounds};

  // perform 2 swaps, one for read, one for write
  totalCost |= prefixSwap*2;

  // run partition on l such that values in storage are partitioned from values in query
  totalCost |= partition(m+n, w);

  return totalCost;
}

int main() 
{
    std::ofstream file1("our_scheme.csv");
    std::ofstream file2("baseline.csv");
    for (int i: {5, 10}) {
        int m = 1 << i;
        int j = i;
        while (j < 30) {
            int n = 1 << j;
            int t = n;
            int num_steps = t/m;
            printf("m = %d n = %d "  "\n", m, n); 
            for (int w: {32,256,2048})
            {
                const auto totalCost_our = go(w, n, m, t);
                const auto totalCost_baseline = baseLine(w, n, m);
                cost costPerAccess_our = {
                    .n_bits = totalCost_our.n_bits / t,
                    .n_rounds = totalCost_our.n_rounds / num_steps,
                };
                std::cout << totalCost_baseline << '\n';
                cost costPerAccess_baseline = {
                  .n_bits = totalCost_baseline.n_bits / m,
                  .n_rounds = totalCost_baseline.n_rounds,
              };
                std::cout << "amortized cost: \n" << costPerAccess_our << "\n\n";
                file1 << m << ", "
                 << n << ", "
                 << w << ", "
                 << costPerAccess_our.n_bits << ", "
                 << costPerAccess_our.n_rounds
                 << "\n";

                 std::cout << "amortized cost: \n" << costPerAccess_baseline << "\n\n";
                 file2 << m << ", "
                  << n << ", "
                  << w << ", "
                  << costPerAccess_baseline.n_bits << ", "
                  << costPerAccess_baseline.n_rounds
                  << "\n";
            }
            j += 1;
        }
        
    }
    return 0;
}