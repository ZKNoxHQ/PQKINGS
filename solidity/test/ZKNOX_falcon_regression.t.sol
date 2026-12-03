// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import "../src/ZKNOX_falcon_utils.sol";
import "../src/ZKNOX_falcon_core.sol";
import "../src/ZKNOX_NTT_falcon.sol";
import "../src/ZKNOX_HashToPoint.sol";
import "../src/ZKNOX_ethfalcon.sol";
import "../src/ZKNOX_epervier.sol";

contract ZKNOX_FalconRegressionTest is Test {
    ZKNOX_ethfalcon ethfalcon;
    ZKNOX_epervier epervier;

    function setUp() public {
        ethfalcon = new ZKNOX_ethfalcon();
        epervier = new ZKNOX_epervier();
    }

    function _modPow(uint256 base, uint256 exp, uint256 mod) internal pure returns (uint256 res) {
        res = 1;
        base %= mod;
        while (exp > 0) {
            if (exp & 1 == 1) res = mulmod(res, base, mod);
            base = mulmod(base, base, mod);
            exp >>= 1;
        }
    }

    function _getPublicKey() internal pure returns (uint256[] memory pkc) {
        // Public key from ZKNOX_ethfalcon.t.sol
        // forgefmt: disable-next-line
        uint256[32] memory tmp_pkc = [5662797900309780854973796610500849947334657117880689816302353465126500706865, 19773102689601973621062070293263100534733440101750387150077711329493973274058, 14606681890476865709816748627007131256488820167404174518724605890405097603719, 15845234755931409677594030697035096324340457247480758851130851814703350289524, 5524941775098342886171484209767745714294893760953145782448900256027476885810, 15301033023652038200658165594502048003364566882283859976805808429697192567788, 18875246040654000517074755552890901133645669291006567534900678519700207707731, 11843395683334522200668269515783436692309636627649985746204914551011013629864, 8419305811746464065544475584323153271481428319969733938911379662274846467111, 18343417927809591481517183183479503623951147924071925629514120039495430967592, 10007451325105194000131443764495043320645967197761209321537835667210153693191, 779487061150515667795843171268512499191273448454307717194241961063365614179, 14889466660684110621550004892629051623956217990147793956971155241422811501259, 2995124819739638247263964985959552967489690950312509006670204449438399867779, 16698797261630410217796026169071784061995015858612862963622742163763641855864, 13129716852402613948762495927854872029721399215764359316540986925328111906305, 8620514528683669238836845045565231437047299941974001946945409334379184590766, 5184181041252042291984928267300200431567362250531180743278111084485128161037, 15555356690664302555826193017277818624355238475260445618945780405430020481200, 19264077329172342356817033544893125657281034846341493111114385757819435942150, 8708853592016768361541207473719404660232059936330605270802350059910738161396, 21018648773068189736719755689803981281912117625241701774409626083005150670687, 267026197077955750670312407002345619518873569178283514941902712705828521229, 14359242962640593260752841229079220345384234239741953227891227234975247894859, 8320354099602406351863744856415421903486499003224102136141447162113864442068, 17564344674783852357247325589247473882830766139750808683064015010041459773180, 12601232530472338126510941067000966999586933909071534455578397454667291628041, 17820703520112071877812607241017358905719406745793395857586668204300579510382, 20977963461796112341763752649093803701879441191599296283127418471622134932903, 5627732773047409045458881938100601008133088383905060686572856121439798106767, 2602661464000108367786729796742170641292899005030508211661215565063118195399, 20110282897068872581106488251090599973196923955248066799683528955504800771309];
        pkc = new uint256[](32);
        for (uint256 i = 0; i < 32; i++) {
            pkc[i] = tmp_pkc[i];
        }
    }

    function test_rejectForgedSignature() public view {
        uint256[] memory pkc = _getPublicKey();
        uint256[] memory ntth = _ZKNOX_NTT_Expand(pkc);

        bytes memory message = "Arbitrary forged message";
        bytes memory salt = new bytes(40);

        uint256[] memory hashed = hashToPointRIP(salt, message);
        uint256[] memory hashedNtt = _ZKNOX_NTTFW_vectorized(hashed);

        uint256[] memory s2Ntt = new uint256[](512);
        for (uint256 i = 0; i < 512; i++) {
            uint256 invH = _modPow(ntth[i], q - 2, q);
            s2Ntt[i] = mulmod(hashedNtt[i], invH, q);
        }
        uint256[] memory s2 = _ZKNOX_NTT_Compact(_ZKNOX_NTTINV_vectorized(s2Ntt));

        bool result = ethfalcon.verify(message, salt, s2, pkc);
        assertFalse(result, "Forged signature with huge s2 norm should be rejected");
    }

    function test_falconNormalizeChecksIndex511() public pure {
        uint256[] memory s1 = new uint256[](512);
        uint256[] memory s2 = new uint256[](32);
        uint256[] memory hashed = new uint256[](512);

        // Set only index 511 of hashed to 6144; 6144^2 = 37,748,736 > sigBound (34,034,726)
        hashed[511] = 6144;
        assertFalse(falcon_normalize(s1, s2, hashed), "Index 511 of s1 must be included in norm");

        // Reset hashed[511] and set index 511 of s2 (highest 16 bits of word 31) to 6144
        hashed[511] = 0;
        s2[31] = uint256(6144) << 240;
        assertFalse(falcon_normalize(s1, s2, hashed), "Index 511 of s2 must be included in norm");
    }

    function test_falconNormalizeRejectsOutOfRangeS2() public pure {
        uint256[] memory s1 = new uint256[](512);
        uint256[] memory s2 = new uint256[](32);
        uint256[] memory hashed = new uint256[](512);

        // Non-canonical s2[0] = q + 1 (12290) would underflow sub(q, s2i) to -1 mod 2^256 if unchecked
        s2[0] = q + 1;
        assertFalse(falcon_normalize(s1, s2, hashed), "Non-canonical s2 >= q must be rejected");
    }

    function test_epervierChecksIndex511() public {
        bytes memory salt = new bytes(40);
        uint256[] memory cs1 = new uint256[](32);
        uint256[] memory cs2 = new uint256[](32);

        // Set index 511 of s1 to 6144 (6144^2 = 37,748,736 > sigBound)
        cs1[31] = uint256(6144) << 240;

        vm.expectRevert("norm too large");
        epervier.recover("test", salt, cs1, cs2, 1);
    }
}
