pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {HonkVerifier} from "../src/Verifier.sol";

contract VerifierTest is Test {
    HonkVerifier verifier;
    bytes proof;
    bytes32[] publicInputs;

    function setUp() public {
        verifier = new HonkVerifier();
        proof = vm.readFileBinary("../circuits/target/proof");
        bytes memory raw = vm.readFileBinary("../circuits/target/public_inputs");

        for (uint256 i = 0; i < raw.length / 32; i++) {
            bytes32 word;
            assembly {
                word := mload(add(raw, add(32, mul(i, 32))))
            }
            publicInputs.push(word);
        }
    }

    function test_validProof() public view {
        assertTrue(verifier.verify(proof, publicInputs));
    }

    function test_tamperedPublicInputReverts() public {
        publicInputs[0] = bytes32(uint256(publicInputs[0]) + 1);
        vm.expectRevert();
        verifier.verify(proof, publicInputs);
    }

    function test_wrongPublicInputsLengthReverts() public {
        publicInputs.pop();
        vm.expectRevert();
        verifier.verify(proof, publicInputs);
    }

    function test_tamperedProofReverts() public {
        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 0x01);
        vm.expectRevert();
        verifier.verify(proof, publicInputs);
    }
}
