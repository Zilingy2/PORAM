# Running and benchmarking PORAM

## Generating data points

To replicate data used in our evaluation, run 
```
$ make evaluation
$ ./evaluation
```
This will save the result of our scheme in our_scheme.csv and the baseline result in baseline.csv. 

## User input parameters

To run our code with user input parameters, run
```
$ make main
$ ./main <log word size> <log memory size> <log num processors> <log number accesses>
```
