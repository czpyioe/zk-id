// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.27;

import {Script, console} from "forge-std/Script.sol";
import {HonkVerifier} from "../src/Verifier.sol";

contract VerifyProof is Script {
    function run() external {
        bytes memory proof = vm.readFileBinary("../circuits/target/proof");
        bytes memory raw = vm.readFileBinary("../circuits/target/public_inputs");

        // public_inputs is a flat list of 32-byte field elements
        bytes32[] memory publicInputs = new bytes32[](raw.length / 32);
        for (uint256 i = 0; i < publicInputs.length; i++) {
            bytes32 word;
            assembly {
                word := mload(add(raw, add(32, mul(i, 32))))
            }
            publicInputs[i] = word;
        }

        vm.startBroadcast();
        HonkVerifier verifier = new HonkVerifier();
        vm.stopBroadcast();
        console.log("HonkVerifier deployed at", address(verifier));

        bool ok = verifier.verify(proof, publicInputs);
        console.log("proof valid:", ok);
        require(ok, "proof rejected");
    }
}
