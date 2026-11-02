```
cd circuits
bb write_vk -b target/age_country_check.json -o target -t evm
bb prove -b target/age_country_check.json -w target/age_country_check.gz -o target -t evm
bb write_solidity_verifier -k target/vk -o target/Verifier.sol -t evm
cp target/Verifier.sol ../contracts/src/Verifier.sol
```


```
anvil
forge script script/VerifyProof.s.sol --rpc-url http://127.0.0.1:8545 --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 --broadcast
```