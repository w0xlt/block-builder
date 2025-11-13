# Block Builder

1. `sudo apt install cmake git ninja`
2. `git clone https://github.com/w0xlt/block-builder`
4. [Install VCPKG](https://learn.microsoft.com/en-us/vcpkg/get_started/get-started?pivots=shell-bash)
5. Add the following `CMakeUserPresets.json`:
```json
{
  "version": 2,
  "configurePresets": [
    {
      "name": "default",
      "inherits": "vcpkg",
      "environment": {
        "VCPKG_ROOT": "<vcpkg_path>"
      }
    }
  ]
}
```
6. `cmake --preset=default`
7. `cmake --build build -j (math (nproc) +1)`
8. `./build/blk_proposal` #OP_TRUE
9. `./build/blk_proposal --payout-script 0014009d56fa0b10f226e71eb5ca6b85a2ea125b9300`
