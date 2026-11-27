using System;
using System.Numerics;
using Crypto.Utils;

namespace Crypto.EC.Maths.Prime
{
    public class PrimeField : IField
    {
        public BigInteger Prime { get; }

        public PrimeField(BigInteger prime)
        {
            Prime = prime;
        }

        public FieldValue Value(BigInteger i)
        {
            i = i % Prime;
            if (i < 0)
            {
                i += Prime;
            }

            return new FieldValue(i);
        }

        public FieldValue Negate(FieldValue a) => Value(-a.Value);

        public FieldValue Add(FieldValue a, FieldValue b) => Value(a.Value + b.Value);
        public FieldValue Sub(FieldValue a, FieldValue b) => Value(a.Value - b.Value);

        public FieldValue Multiply(FieldValue a, FieldValue b) => Value(a.Value * b.Value);
        public FieldValue Divide(FieldValue a, FieldValue b) => Multiply(a, Invert(b));

        private FieldValue Invert(FieldValue a)
        {
            var (gcd, x, y) = ExtendedEuclidean(a.Value, Prime);

            SecurityAssert.Assert((a.Value * x + Prime * y) % Prime == gcd);

            if (gcd != 1)
            {
                // Either n is 0, or p is not a prime number.
                throw new Exception($"{a.Value} has no multiplicative inverse modulo {Prime}");
            }

            return Value(x);
        }
        
        private static (BigInteger GCD, BigInteger X, BigInteger Y) ExtendedEuclidean(BigInteger a, BigInteger b)
        {
            BigInteger s, oldS, t, oldT, r, oldR;

            (s, oldS) = (0, 1);
            (t, oldT) = (1, 0);
            (r, oldR) = (b, a);

            while (r != 0)
            {
                var quotient = oldR / r;
                
                (oldR, r) = (r, oldR - quotient * r);
                (oldS, s) = (s, oldS - quotient * s);
                (oldT, t) = (t, oldT - quotient * t);
            }

            return (oldR, oldS, oldT);
        }

        public override bool Equals(object? obj)
        {
            if (ReferenceEquals(null, obj)) return false;
            if (ReferenceEquals(this, obj)) return true;
            var other = obj as PrimeField;
            return other != null && Equals(other);
        }

        protected bool Equals(PrimeField other) => Prime.Equals(other.Prime);

        public override int GetHashCode() => Prime.GetHashCode();
    }
}