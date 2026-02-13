#include "pram.hpp"

size_t logicalAddressSize(size_t n) {
  return ceil(log2(n));
}

size_t avgAddressSize(size_t n) {
  // average bit size of an address. 
  return ceil(0.5*ceil(log2(2*n)))+1;
}

// average size of a time stamp when there are n things in storage
size_t avgTimeStampSize(size_t n) {
  return ceil(log2(2*n));
}

// S0 and S1 holds [x] [y] and want to compute [xy]
// x, y are in mod n
cost mult(size_t n) {
  cost totalCost = FREE;

  // Dealer generates beaver triples a, b, c mod n and distributes to S0, S1
  // optimization: Use PRG to generate [a], [b], dealer provides 1 [c] while
  // the other [c] is generated with PRG
  // This is performed in preprocessing phase
  totalCost |= {.n_bits = ceil(log2(n)), .n_rounds = 0};

  // S0, S1 compute [d] = [x] - [a], [e] = [y]-[b] and open them
  totalCost |= {.n_bits = 2*ceil(log2(n)), .n_rounds = 1};

  // rest of computation is local and follow standard MPC multiplication
  return totalCost;
}

// S0, S1 hold a list of n items of w bits on indicators of ind bits
// S0, S1 at the end of the protocol holds a sorted list 
cost sort(size_t n, size_t w, size_t ind) {
  cost totalCost = FREE;

  // tag a secret sequence ID on each query

  // radix sort the items by calling partition on each bit
  totalCost |= (partition(n, ind+ceil(log2(n)))) * ind;

  // open the IDs so each party can locally match values
  totalCost |= {
    .n_bits = ceil(log2(n))*n*2,
    .n_rounds = 1
  };

  return totalCost;
}

// MPC protocol that converts XOR secret shares into additive shares
// s0 holds shares of x, a boolean bit while a trusted Dealer provides randomness
// at the end of the protocol, s0 and s1 hold additive arithmetic shares of [x mod n] 
cost convertShare(size_t n) {
  cost totalCost = FREE;

  // Dealer preprocesses random bit a and sends arithmetic share [a mod n] 
  // and boolean shares [a] to S0, S1
  // optimization: use prg to generate S0's share
  totalCost |= {.n_bits = ceil(log2(n)) + 1, .n_rounds = 0};

  // S0, S1 locally compute boolean shares [a xor x] and open
  totalCost |= {.n_bits = 2, .n_rounds = 1};

  // S0, S1 locally compute [x mod n]. Details omitted. see paper

  return totalCost;
}

// S0, S1 holds arithmetic sharing of x mod n
// S0, S1 compute [x == c] where c is a constant
cost equalityModN(size_t n) {
  cost totalCost = FREE;

  // Dealer preprocesses random a mod n and distributes [a mod n] and a [onehot(a)] to S0,S1
  // Optimization: PRG seed
  totalCost |= {.n_bits = n + ceil(log2(n)), .n_rounds = 0};

  // S0, S1 compute [x + a mod n] and opeN
  totalCost |= {.n_bits = 2*ceil(log2(n)), .n_rounds = 1};

  // rest of protocol is local. See paper for more details

  return totalCost;
}

// cost for multiplying a single bit, b, with a string of size n
cost multiplyBitWithString(size_t n) {
  // in parallel, AND each bit in n with b
  return AND^n;
}

// cost for secure shuffle for three parties 
// 
// Naive protocol is as follows:
// (1) A secret shares its share, sends shares to B, D
// (2) B and D shuffle
// (3) B secret shares its share, sends shares to A, D
// (4) A and D shuffle
// (5) D sends its share to B
// Optimization is to realize D's shares in steps (1) and (3) can be
// pseudorandom and input independent, and hence step (5) can be done in preprocessing.
// Total cost is two rounds and 3 shares proportional to list
cost secShuffle(std::uint64_t n, size_t w) { 
  return {
    .n_bits = 3 * w * n,
    .n_rounds = 2,
  };
}

// output x = y where x and y are length of n
cost equality(size_t n) {
  cost totalCost = FREE;
  // S0, S1 locally compute [B] such that B_i = xi XOR yi

  // in parallel, convert each bit of B into an arithmetic share of mod n
  totalCost |= convertShare(n+1)^n;

  // S0, S1 locally compute sum of B; this is free

  // Servers check if sum == 0
  totalCost |= equalityModN(n+1);

  return totalCost;
}

// takes in a bit b, two values, x, y and outputs x if b = 1, y if b = 0
// x and y are of size n bits
cost mux(size_t n) {
  // for each bit in x and y, compute s AND (x XOR y) XOR x
  // compute bitwise x XOR y in parallel, , then s AND (x XOR y) in parallel,
  // then s AND (x XOR y) XOR x in parallel
  return (XOR^n) | (AND^n) | (XOR^n) ;
}

// takes in a bit b, two values, x, y and switch the order of x and y if b = 1
// x and y are of size n bits
cost swap(size_t n) {
  // for each bit in x and y, compute s AND (x XOR y) XOR x and s AND (x XOR y) XOR y
  // compute bitwise x XOR y in parallel, , then s AND (x XOR y) in parallel, then s AND (x XOR y) XOR x in parallel, and s AND (x XOR y) XOR y
  return (XOR^n) | (AND^n) | (XOR^n) | (XOR^n) ;
}


// takes in a bitwise secret shared list l of n elements each of w bits. 
// each element in l is tagged with 0 or 1
// partition l such that all 0 tagged elements appear infront of 1 tagged elements in a stable way
cost partition(size_t n, size_t w) {
  cost totalCost = FREE;

  // parties convert all tags of element in l to in parallel
  totalCost |= (convertShare(n+1))^n;

  // parties compute for each indices in l, the number of 0 tagged elements on the leftof it, we call the resulting list zeros
  // parties compute for each indices in l, the number of 1 tagged elements on the leftof it, we call the resulting list ones
  // parties compute the total number of 0 tagged elements, we call this value total_zeros
  // only addition is performed, so the computations are free

  // parties compute a secret shared index that indicates the destination for each element in l, we call the resulting list dst
  // if the ith element is 0 tagged, its destination index is zeros_i
  // if the ith element is 1 tagged, its destination index is total_zeros + ones_i
  // dst_i can be computed with local computation and two multiplications in parallel
  totalCost |= mult(n+1)^(2*n);

  // shuffle dst and list of values
  totalCost |= secShuffle(n, ceil(log2(n+1))+w);

  // open dst
  totalCost |= {.n_bits = 2*n*ceil(log2(n+1)), .n_rounds = 1};

  // locally rearrange l base on the opened destinations

  return totalCost;
}

cost unpartition(size_t n, size_t w) {
  // locally rearrange as prescribed by inverse permutation from partition
  // then unshuffle
  return secShuffle(n, ceil(log2(n+1))+w);
}

size_t querySize(size_t n, size_t w) {
  // size of value + size of address + 1 bit for W/R + 1 bit for dummy tag
  return w + ceil(log2(n/2)) + 2;
}

// the cost to read and update the base case position map
cost scan(size_t n, size_t w, size_t m) {
  cost totalCost = FREE;

  // run sort on the list of queries and the base case position map on logical index
  totalCost |= sort(2*m, querySize(n, w), logicalAddressSize(n));

  // result a list, l, of length 3p that places a query infront of its corresponding value in the position map

  // produce a bit array b such that b_i indicates that l_i's logical address = l_i+1's logical address
  totalCost |= equality(ceil(log2(n)))^(2*m-1);

  // handle writes:
  // swap values in l base on b
  // results in a list that has values in query and in storage swapped 
  totalCost |= swap(w)^(2*m-1);

  // handle reads:
  // same cost as write, but handled separately
  totalCost |= swap(w)^(2*m-1);

  // run partition on l such that values in storage are partitioned from values in query
  totalCost |= partition(2*m, w);

  return totalCost;
}

cost makeSchedule(std::uint64_t t) {
  // dealer sends precomputed schedule to s0 and s1
  // each row of schedule contains an initial time that the corresponding value
  // is first inserted into storage
  // and a list of logn addresses that the value next moved to
  // s0 locally generates its shares
  // the dealer sends to s1 the difference between actual schedule and s0's shares

  return {
    .n_bits = (ceil(log2(2*t)) + ceil(log2(t))*avgAddressSize(t))*2*t,
    .n_rounds = 0
  }; 
}

// initializing the ORAM. Takes as input number of values in storage, word size, level of ORAM.
// max access is default to t. ORAM can handle up to t queries then we need to refresh it.
cost readSchedule(size_t t, size_t m)
{
  cost totalCost = FREE;

  // for each query, dealer sends a row to a time stamp to S1, S2, optimizing with PRG
  totalCost |= {.n_bits = avgTimeStampSize(t), .n_rounds = 0};

  // for each last accessed time, servers run mux to replace placeholder queries with placeholder timestamp
  totalCost |= mux(avgTimeStampSize(t));

  // we compute the cost for reading schedule for one query first

  // s0 and s1 opens pi(t) by sending their shares in parallel
  totalCost |= {.n_bits = avgTimeStampSize(t)*2, .n_rounds = 1};

  // s0 and s1 compute T XOR t, which is free

  // next the servers compute the a one-hot encoding of the position of 
  // the most significant 1 bit in T XOR t

  // Servers convert each bit of T xor t into an arithmetic share of mod log n + 1
  totalCost |= convertShare(ceil(log2(t)) + 1)^(ceil(log2(t)));

  // S0, S1 locally compute prefix sum of the arithmetic shares of T XOR t

  // Servers compute B such that B_i = sum_i == 1 in parallel 
  totalCost |= equalityModN(ceil(log2(t))+1)^(ceil(log2(t)));

  // S0, S1 recompute B_i = B_i XOR B_i+1. This is free

  // address = sum (row[j] * b[j]) for all j
  // compute all row[j] * b[j] in parallel
  totalCost |= multiplyBitWithString(avgAddressSize(t))^(ceil(log2(t)));

  // then add them together by XORing them together. This is free

  // next S0 S1 obtains a list of log t dummy address shares, one on each level of storage
  // optimizing using PRG and sending dummy addresses only on non-empty levels of storage
  totalCost |= {.n_bits = (ceil(0.5*ceil(log2(t)))*avgAddressSize(t)), .n_rounds = 0};

  // S0, S1 replaces the correct dummy address with the real address
  totalCost |= mux(avgAddressSize(t))^(ceil(0.5*ceil(log2(t))));

  return totalCost;
}

cost readValue(size_t t, size_t w, size_t m) {
  cost totalCost = FREE;

  // S0 S1 opens the list of addresses to read from 
  totalCost |= {.n_bits = 2*avgAddressSize(t)*ceil(log2(t))*m};

  // locally read from storage

  return totalCost;
}

cost shuffleWrite(size_t t, size_t w, size_t m)
{
  // parties shuffle values from levels before the first empty level 
  // on average this incurs cost log(t)
  cost totalCost = secShuffle(m*ceil(log2(t)), w);

  // parties locally insert permuted values into storage

  return totalCost;
}

// reshares true values to placeholder values
cost dup(size_t m, size_t w, size_t n)
{
  cost totalCost = FREE;
  // Undo dedup by sorting the list of queries by their memory addresses
  totalCost |= unpartition(m, querySize(n, w));

  // replace placeholder values with its neighboring value
  totalCost |= (mux(w)^(m-1));

  return totalCost;
}

cost dupTop(size_t m, size_t w, size_t n)
{
  cost totalCost = FREE;
  totalCost |= unpartition(m, querySize(n, w));
  // there are more than 2 duplicate queries on the top level of ORAM
  // does not suffice to replace placeholder values with its neighboring value because 
  // there can be multiple placeholder values consecutively

  // use work efficient parallel prefix sum to replace placeholder values with the closest real values
  cost muxCost = (mux(w));
  totalCost |= {.n_bits = m* muxCost.n_bits, .n_rounds = (2*ceil(log2(m))-2) * muxCost.n_rounds};

  return totalCost;

}

// replaces duplicate queries with a dummy query
cost dedup(size_t n, size_t w, size_t m) {
  cost totalCost = FREE;

  // run circuit to determine if query is a placeholder on n queries 
  // this is free because we include a bit to indicate if the query is a placeholder

  // q is the list of queries
  // produce a bit vector b, such that b_i = 1 if q_i+1 = q_i
  // if q_i+1 is equal to q_i b_i = 1
  totalCost |= equality(ceil(log2(n)))^(m-1);

  // replace q_i with a place holder if b_i is 1 by running MUX
  totalCost |= mux(ceil(log2(n)))^(m-1);

  //partition
  totalCost |= partition(m, querySize(n, w));

  return totalCost;
}

// Takes as input number of values in storage (including dummy values), word size, number of queries, level of Oram.
cost access(size_t n, size_t w, size_t m, size_t t) {
  cost totalCost = FREE;


  if (n <= m) {
    // if we reached basecase position map, scan it.
    totalCost |= dedup(n, w, m);
    return totalCost | scan(n, w, m);
  }

  // reads position map
  // note that in the recursive case, we can run deduplication in parallel with
  // the next recursive access.
  totalCost |= (dedup(n, w, m) + access(n / 2, 2*ceil(log2(t)), m, t));

  // dup the results of the position map responses
  totalCost |= dup(m, ceil(log2(t)), ceil(n/2));

  // we shuffle the storage and writes back the values from the previous access to storage in parallel 
  // of reading the position map
  totalCost += shuffleWrite(t, w, m);

  // In parallel read m rows of the schedule
  totalCost |= readSchedule(t, m)^m;

  // reads values
  totalCost |= readValue(t,w,m);

  return totalCost;
}

cost go(size_t w, size_t n, size_t m, size_t t) {
  size_t k = m;
  cost totalCost = FREE;
  {
    // access n elements
    totalCost |= sort(m, querySize(n, w), ceil(log2(n)));

    // ORAM contains 2n, since for every real value, there is a dummy value
    totalCost |= access(n, w, m, t);

    totalCost |= dupTop(m, w, n);

    // return the queries with their values to their initial sequence
    totalCost |= secShuffle(m, w);
  }

  totalCost *= (t / m);

  int levels = log2(t) - log2(m);
  totalCost += (makeSchedule(t)^levels);
  return totalCost;

}