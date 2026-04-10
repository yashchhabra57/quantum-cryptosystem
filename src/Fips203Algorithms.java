import java.util.Arrays;
import java.util.Scanner;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import java.security.Security;

public class Fips203Algorithms {

    static final int[] zeta = {
            1, 1729, 2580, 3289, 2642, 630, 1897, 848,
            1062, 1919, 193, 797, 2786, 3260, 569, 1746,
            296, 2447, 1339, 1476, 3046, 56, 2240, 1333,
            1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
            289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
            650, 1977, 2513, 632, 2865, 33, 1320, 1915,
            2319, 1435, 807, 452, 1438, 2868, 1534, 2042,
            2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
            17, 2761, 583, 2649, 1637, 723, 2288, 1100,
            1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
            1703, 1651, 2789, 1789, 1847, 952, 1461, 2687,
            939, 2308, 2437, 2388, 733, 2337, 268, 641,
            1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
            1063, 319, 2773, 757, 2099, 561, 2466, 2594,
            2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
            1722, 1212, 1874, 1029, 2110, 2935, 885, 2154

    };
    static final int n = 256;
    static final int q = 3329;
    static final int k = 3;     // Kyber768
    static final int du = 10;   // compress params (u)
    static final int dv = 4;

    public class Shake128Example {
        public static void main(String[] args) {
            Security.addProvider(new BouncyCastleProvider());
            String input = "Hello, SHAKE128!";
            byte[] inputData = input.getBytes();
            SHAKEDigest shake128 = new SHAKEDigest();
            shake128.update(inputData, 0, inputData.length);
            byte[] output = new byte[32];
            shake128.doFinal(output, 0);
            System.out.printf("SHAKE128 Hash: %02x%n", new java.math.BigInteger(1, output));
        }
    }

    public class Shake128Validation {
        public static void main(String[] args) {
            Security.addProvider(new BouncyCastleProvider());
            String originalData = "Hello, SHAKE128!";
            byte[] originalHash = hashData(originalData, 32);
            String dataToValidate = "Hello, SHAKE128!";
            byte[] validationHash = hashData(dataToValidate, 32);
            boolean isValid = java.util.Arrays.equals(originalHash, validationHash);
            System.out.println("Data is valid: " + isValid);
        }

        private static byte[] hashData(String data, int outputLength) {
            SHAKEDigest shake128 = new SHAKEDigest();
            byte[] inputData = data.getBytes();
            shake128.update(inputData, 0, inputData.length);
            byte[] output = new byte[outputLength];
            shake128.doFinal(output, 0);
            return output;
        }
    }

    public static byte[] BitsToBytes(int[] b){
        int length = b.length;
        int byteLength = (length + 7)/ 8;
        byte[] B = new byte[length];

        for(int i = 0; i < length; i++){
            if ((b[i] & 1) != 0) {
                B[i >> 3] |= (byte) (1 << (i & 7));
            }
        }
        return B;
    }

    public static int[] BytesToBits(byte[] B){
        int length  = B.length;
        int[] b = new int[8 * length];


        for(int i = 0; i < length; i++){
            int v = B[i] & 0xFF;
            for(int j = 0; j < 8; j++){
                b[8 * i + j] = (v >> j) & 1;
            }
        }
        return b;
    }


    public static byte[] ByteEncode(int[] F, int d){
        int b = 1 << d;
        byte[] out = new byte[(256 * d + 7)/8];

        int bitpos = 0;

        for(int i = 0; i < 256; i++){
            int val = F[i] % b; if (val < 0) val += b;
            for(int j = 0; j < d; j++){
                if (((val >> j) & 1) != 0) out[bitpos >> 3] |= (byte)(1 << (bitpos & 7));
                bitpos++;
            }

        }
        return out;

    }
    public static int[] ByteDecode(byte[] B, int d) {
        int[] F = new int[256];
        int m = 1 << d;
        int bitpos = 0;

        for (int i = 0; i < 256; i++) {
            int sum = 0;

            for (int j = 0; j < d; j++) {
                int bit = (B[bitpos >> 3] >> (bitpos & 7)) & 1;
                sum |= (bit << j);
                bitpos++;
            }

            F[i] = sum;
        }

        return F;
    }
    public static int[] SampleNTT (byte[] B){
        int[] a_cap  = new int[256];
        int j = 0;
        int i = 0;

        byte[] C = new byte[3];

        while(j < 256){

            int d1 = B[i] + 256 * (B[i + 1] % 16); // CODE HERE
            int d2 = (B[i + 1] / 16) + 16 * B[i + 2] ;// CODE HERE

            if(d1 < q){
                a_cap[j] = d1;
                j++;
            }
            if(d2 < q && j < 256){
                a_cap[j] = d2;
                j++;
            }
        }
        return a_cap;
    }
    public static int[] SamplePolyCBD(byte[] B) { // η = 2
        final int n_long = 2;
        final int[] f = new int[256];
        if (B.length < 128) throw new IllegalArgumentException("CBD needs 128 bytes for eta=2");
        int bitpos = 0;
        for (int i = 0; i < 256; i++) {
            int x = 0, y = 0;
            for (int t = 0; t < n_long; t++) {
                int bx = (B[bitpos >> 3] >> (bitpos & 7)) & 1; bitpos++;
                x += bx;
            }
            for (int t = 0; t < n_long; t++) {
                int by = (B[bitpos >> 3] >> (bitpos & 7)) & 1; bitpos++;
                y += by;
            }
            int v = x - y;
            if (v < 0) v += q;
            f[i] = v;
        }
        return f;
    }

    public static int[] NTT (int[] f){

        int[] f_cap = Arrays.copyOf(f,f.length);
        int i = 1;

        for(int len = 128; len >= 2; len /= 2){
            for(int start = 0; start < 256; start += 2 * len ){
                int zetaValue = zeta[i]; // CODE HERE
                i++;
                for(int j = start; j < start + len; j++){
                    int t = (zetaValue * f_cap[j + len]) % q;
                    f_cap[j + len] = (f_cap[j] - t ) % q;
                    f_cap[j] = (f_cap[j] + t) % q;

                }
            }
        }
        return f_cap;

    }

    public static int[] InvNTT(int[] f_hat){
        int[] f = Arrays.copyOf(f_hat, f_hat.length);
        int i = 127;
        for(int len = 2; len <= 128; len *= 2){
            for(int start = 0; start < 256; start += 2 * len){
                int zetaValue =  zeta[i];
                i--;
                for(int j = start; j < start + len; j++){
                    int t = f[j];
                    f[j] = (t + f[j + len]) % q;
                    f[j + len] = zetaValue * (f[j + len] - t) % q;

                }
            }
        }
        for(int k = 0; k < 256; k++) {
            f[k] = (f[k] * 3303) % q;
        }
        return f;
    }
    public static final int[] gamma_array = {
            17, -17, 2761, -2761, 583, -583, 2649, -2649,
            1637, -1637, 723, -723, 2288, -2288, 1100, -1100,
            1409, -1409, 2662, -2662, 3281, -3281, 233, -233,
            756, -756, 2156, -2156, 3015, -3015, 3050, -3050,
            1703, -1703, 1651, -1651, 2789, -2789, 1789, -1789,
            1847, -1847, 952, -952, 1461, -1461, 2687, -2687,
            939, -939, 2308, -2308, 2437, -2437, 2388, -2388,
            733, -733, 2337, -2337, 268, -268, 641, -641,
            1584, -1584, 2298, -2298, 2037, -2037, 3220, -3220,
            375, -375, 2549, -2549, 2090, -2090, 1645, -1645,
            1063, -1063, 319, -319, 2773, -2773, 757, -757,
            2099, -2099, 561, -561, 2466, -2466, 2594, -2594,
            2804, -2804, 1092, -1092, 403, -403, 1026, -1026,
            1143, -1143, 2150, -2150, 2775, -2775, 886, -886,
            1722, -1722, 1212, -1212, 1874, -1874, 1029, -1029,
            2110, -2110, 2935, -2935, 885, -885, 2154, -2154
    };
    static byte[] hex(byte[] a, int max) {
        StringBuilder sb = new StringBuilder();
        int upto = Math.min(a.length, max);
        for (int i = 0; i < upto; i++) sb.append(String.format("%02x", a[i]));
        if (a.length > max) sb.append("…");
        return sb.toString().getBytes();
    }


    private static int[] BaseCaseMultiply(int a0, int a1, int b0, int b1, int gamma){
        int c0 = ((a0 * b0) + (a1 * b1 * gamma)) % q;
        int c1 = ((a0 * b1) + (a1 * b0)) % q;
        return new int[]{c0,c1};
    }

    public static int[] MultiplyNTTs(int[] f, int[] g){
        int[] h = new int[256];
        for(int i = 0; i < 128; i++){
            int f0 = f[2 * i];
            int f1 = f[2 * i + 1];
            int g0 = g[2 * i];
            int g1 = g[2 * i + 1];
            int gamma = gamma_array[i];

            int [] c = BaseCaseMultiply(f0,f1,g0,g1,gamma);
            h[2 * i] = c[0];
            h[2 * i + 1] = c[1];

        }
        return h;

    }
    public static byte[][] K_PKE_KeyGen(byte[] d){

        byte[] rho  = G(concat(d, new byte[]{0}));
        byte[] sigma = G(concat(d, new byte[]{1}));

        int [][][] A = new int[k][k][];
        for(int i = 0; i < k; i++) {
            for(int j = 0; j < k; j++){
                A[i][j] = SampleNTT(concat(rho, new byte[] {(byte) j, (byte) i}));

            }
        }
        int[][] s = new int[k][];
        int[][] e = new int[k][];
        int N = 0;
        for (int i = 0; i < k; i++) {
            s[i] = SamplePolyCBD(PRF(sigma, N++, 128));
        }
        for (int i = 0; i < k; i++) {
            e[i] = SamplePolyCBD(PRF(sigma, N++, 128));
        }
        int[][] sNTT = new int[k][];
        int[][] eNTT = new int[k][];
        for (int i = 0; i < k; i++) {
            sNTT[i] = NTT(s[i]);
            eNTT[i] = NTT(e[i]);
        }
        int[][] tHat = new int[k][];
        for (int i = 0; i < k; i++) {
            tHat[i] = new int[256];
            for (int j = 0; j < k; j++) {
                int[] product = MultiplyNTTs(A[i][j], sNTT[j]);
                for (int l = 0; l < 256; l++) {
                    tHat[i][l] = (tHat[i][l] + product[l]) % q;
                }
            }
            for (int l = 0; l < 256; l++) {
                tHat[i][l] = (tHat[i][l] + eNTT[i][l]) % q;
            }
        }
        byte[] ekPKE = new byte[0];
        for (int i = 0; i < k; i++) {
            ekPKE = concat(ekPKE, ByteEncode(tHat[i], 12));
        }
        ekPKE = concat(ekPKE, rho);

        byte[] dkPKE = new byte[0];
        for (int i = 0; i < k; i++) {
            dkPKE = concat(dkPKE, ByteEncode(sNTT[i], 12));
        }
        return new byte[][]{ekPKE,dkPKE};
    }
    public static byte[] G(byte[] input) {
        SHAKEDigest shake = new SHAKEDigest(128);
        shake.update(input, 0, input.length);
        byte[] output = new byte[32];
        shake.doFinal(output, 0);
        return output;
    }
    public static byte[] Gxof(byte[] input, int outLen) {
        SHAKEDigest shake = new SHAKEDigest(256); // XOF
        shake.update(input, 0, input.length);
        byte[] out = new byte[outLen];
        shake.doOutput(out, 0, outLen);
        return out;
    }

    public static byte[] PRF(byte[] key, int N, int outLen) {
        byte[] in = new byte[key.length + 1];
        System.arraycopy(key, 0, in, 0, key.length);
        in[key.length] = (byte) N;
        return Gxof(in, outLen);
    }

    public static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
    public static byte[] Encrypt(byte[] ekPKE, byte[] m, byte[] r) {

        int[][] tHat = new int[k][];
        int offset = 0;
        for (int i = 0; i < k; i++) {
            byte[] slice = Arrays.copyOfRange(ekPKE, offset, offset + 384);
            tHat[i] = ByteDecode(slice, 12);
            offset += 384;
        }
        byte[] rho = Arrays.copyOfRange(ekPKE, 384 * k, 384 * k + 32);

        int[][][] A = new int[k][k][];
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                A[i][j] = SampleNTT(concat(rho, new byte[]{(byte) j, (byte) i}));
            }
        }

        int[][] rVector = new int[k][];
        int[][] e1 = new int[k][];
        int N = 0;
        for (int i = 0; i < k; i++) {
            rVector[i] = SamplePolyCBD(PRF(r, N++, 128));
        }
        for (int i = 0; i < k; i++) {
            e1[i] = SamplePolyCBD(PRF(r, N++, 128));
        }

        int[] e2 = SamplePolyCBD(PRF(r, N++, 128));

        int[][] rNTT = new int[k][];
        for (int i = 0; i < k; i++) {
            rNTT[i] = NTT(rVector[i]);
        }


        int[][] u = new int[k][256];
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                int[] multiply = MultiplyNTTs(A[i][j], rNTT[j]);
                for (int l = 0; l < 256; l++) {
                    u[i][l] = (u[i][l] + multiply[l]) % q;
                }
            }
            for (int l = 0; l < 256; l++) {
                u[i][l] = (u[i][l] + e1[i][l]) % q;
            }
        }

        int[] mDecoded = ByteDecode(m, 1);
        int[] mu = Decompress(mDecoded,1);

        int[] tDotR = new int[256];
        for (int i = 0; i < k; i++) {
            int[] prod = MultiplyNTTs(tHat[i], rNTT[i]);
            for (int j = 0; j < 256; j++) {
                tDotR[j] = (tDotR[j] + prod[j]) % q;
            }
        }

        int[] v = new int[256];
        for (int j = 0; j < 256; j++) {
            v[j] = (tDotR[j] + e2[j] + mu[j]) % q;
        }

        byte[] c1 = new byte[0];
        for (int i = 0; i < k; i++) {
            c1 = concat(c1, ByteEncode(u[i], du));
        }

        byte[] c2 = ByteEncode(v, dv);
        byte[] ciphertext = concat(c1, c2);

        return ciphertext;
    }

    public static int[] Decompress(int[] input, int d) {
        int[] output = new int[input.length];

        for (int i = 0; i < input.length; i++) {
            output[i] = (input[i] * q + (1 << (d - 1))) / (1 << d) % q;
        }

        return output;
    }
    public static byte[] K_PKE_Decrypt(byte[] dkPKE, byte[] c) {

        int c1Length = 32 * du * k;
        byte[] c1 = Arrays.copyOfRange(c, 0, c1Length);
        byte[] c2 = Arrays.copyOfRange(c, c1Length, c1Length + 32 * dv);

        int[][] uPrime = new int[k][];
        for (int i = 0; i < k; i++) {
            byte[] slice = Arrays.copyOfRange(c1, i * 32 * du, (i + 1) * 32 * du);
            int[] decoded = ByteDecode(slice, du);
            uPrime[i] = Decompress(decoded,du);
        }

        int[] vPrimeDecoded = ByteDecode(c2, dv);
        int[] vPrime = Decompress(vPrimeDecoded,dv);

        int[][] s = new int[k][];
        for (int i = 0; i < k; i++) {
            byte[] slice = Arrays.copyOfRange(dkPKE, i * 384, (i + 1) * 384);
            s[i] = ByteDecode(slice, 12);
        }

        int[] w = new int[256];

        for (int i = 0; i < k; i++) {
            int[] product = MultiplyNTTs(s[i], NTT(uPrime[i]));
            for (int j = 0; j < 256; j++) {
                w[j] = (w[j] + product[j]) % q;
            }
        }

        w = InvNTT(w);

        for (int j = 0; j < 256; j++) {
            w[j] = (vPrime[j] - w[j] + q) % q;
        }

        int[] compressedW = Compress(w, 1);
        byte[] m = ByteEncode(compressedW, 1);



        return m;
    }
    public static int[] Compress(int[] input, int d) {
        int[] output = new int[input.length];
        int mask = (1 << d) - 1;

        for (int i = 0; i < input.length; i++) {
            output[i] = (input[i] * mask + (q / 2)) / q % (1 << d);
        }

        return output;
    }

    public static byte[][] KeyGenInternal (byte[] d, byte[] z){
        byte[][] KpkeKeys = K_PKE_KeyGen(d);
        byte[] ek  = KpkeKeys[0];
        byte[] dk_pke = KpkeKeys[1];
        byte[] hashek = hash(ek);

        byte[] dk = concat(concat(concat(dk_pke, ek), hashek), z);
        return new byte[][] { ek, dk };

    }
    private static byte[] hash(byte[] input) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(input, 0, input.length);
        byte[] output = new byte[32];
        shake.doFinal(output, 0, 32);
        return output;
    }
    public static byte[][] ML_KEM_Encaps_internal(byte[] ek, byte[] m) {
        byte[] hek = hash(ek);
        byte[] gIn = concat(m, hek);
        byte[] Kr = G(gIn);
        byte[] K  = Arrays.copyOfRange(Kr, 0, 32);
        byte[] r  = Arrays.copyOfRange(Kr, 32, 64);

        byte[] c = Encrypt(ek, m, r);

        return new byte[][] { K, c };
    }
    public static byte[] DecapsInternal(byte[] dk, byte[] c) {
        int k = 3;
        byte[] dKpke = Arrays.copyOfRange(dk, 0, 384 * k);

        byte[] ekPke = Arrays.copyOfRange(dk, 384 * k, 768 * k + 32);

        byte[] h = Arrays.copyOfRange(dk, 768 * k + 32, 768 * k + 64);

        byte[] z = Arrays.copyOfRange(dk, 768 * k + 64, 768 * k + 96);

        byte[] m = K_PKE_Decrypt(dKpke, c);

        byte[] mh = concat(m, h);
        byte[] output = G(mh);
        byte[] KPrime = Arrays.copyOfRange(output, 0, 32);
        byte[] rPrime = Arrays.copyOfRange(output, 32, 64);

        byte[] cPrime = Encrypt(ekPke, m, rPrime);

        if (!Arrays.equals(c, cPrime)) {
            byte[] zc = concat(z, c);
            byte[] outputZc = G(zc);
            KPrime = Arrays.copyOfRange(outputZc, 0, 32);
        }

        return KPrime;
    }
    public static byte[][] ML_KEM_KeyGen() {
        byte[] d = new byte[32];
        byte[] z = new byte[32];

        if (d == null || z == null) {
            throw new RuntimeException("Random byte generation failed");
        }
        byte[][] ekdk = KeyGenInternal(d, z);
        byte[] ek = ekdk[0];
        byte[] dk = ekdk[1];

        return new byte[][] { ek, dk };
    }
    public static byte[][] ML_KEM_Encaps(byte[] ek) {
        if (ek == null) {
            throw new IllegalArgumentException("Encapsulation key(ek) must not be null");
        }

        byte[] m = new byte[32];
        new java.security.SecureRandom().nextBytes(m);

        return ML_KEM_Encaps_internal(ek, m);
    }
    public static byte[] MLKEM_Decaps(byte[] dk, byte[] c) {
        byte[] Kprime = DecapsInternal(dk, c);

        return Kprime;
    }
    public static void main(String[] args) {
        byte[][] ekdk = ML_KEM_KeyGen();
        byte[] ek = ekdk[0];
        byte[] dk = ekdk[1];

        byte[][] Kc = ML_KEM_Encaps(ek);
        byte[] K = Kc[0];
        byte[] c = Kc[1];



        byte[] Kprime = MLKEM_Decaps(dk, c);


        System.out.println("ek: " + new String(hex(ek, 64)));
        System.out.println("dk: " + new String(hex(dk, 64)));
        System.out.println("ciphertext length: " + c.length + " bytes");
        System.out.println("K  : " + bytesToHex(K));
        System.out.println("K': " + bytesToHex(Kprime));
        System.out.println("Match: " + Arrays.equals(K, Kprime));
    }
    private static String bytesToHex(byte[] a) {
        StringBuilder sb = new StringBuilder();
        for (byte b : a) sb.append(String.format("%02x", b));
        return sb.toString();
    }






















}

