# memhunter
A tool to find what processes have a certain string in memory.
Originally made for Android, but works on Linux too.

(needs root)

## Usage
```
./memhunter <target string>
```

Example usage
```
./memhunter SuperSecretKey
[+] Found string in PID 468 at 0x748541e4e8ed
[+] Found string in PID 1205 at 0x703d8c806b30
[+] Found string in PID 1344 at 0x703dbc7e1972
```
You can do `cat /proc/[pid]/cmdline` for more info about the processes you find.

## Compilation

Checkout the readme at [this repo](https://github.com/rifting/Zygotroller) for a guide on how to compile C++ for Android.
If not compiling for Android, you can use g++ as normal.
