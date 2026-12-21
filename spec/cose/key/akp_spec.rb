# frozen_string_literal: true

require "cbor"
require "cose/key"
require "cose/key/akp"
require "openssl"

RSpec.describe COSE::Key::AKP do
  def generate(name)
    OpenSSL::PKey.generate_key(name)
  rescue OpenSSL::PKey::PKeyError, ArgumentError, NoMethodError
    skip "ML-DSA is not supported by this OpenSSL"
  end

  describe ".new" do
    it "validates alg presence" do
      expect { COSE::Key::AKP.new(pub: "pub".b) }.to raise_error("Required alg is missing")
    end

    it "validates alg is an ML-DSA algorithm" do
      expect { COSE::Key::AKP.new(alg: -7, pub: "pub".b) }.to raise_error("Unsupported AKP alg -7")
    end

    it "validates presence of at least pub or priv" do
      expect { COSE::Key::AKP.new(alg: -49) }.to raise_error("pub and priv cannot be missing simultaneously")
    end

    it "can build a public key" do
      key = COSE::Key::AKP.new(alg: -49, pub: "pub".b)

      expect(key.alg).to eq(-49)
      expect(key.pub).to eq("pub".b)
      expect(key.priv).to eq(nil)
      expect(key.parameter_set).to eq("ML-DSA-65")
    end
  end

  describe "#serialize" do
    it "encodes kty 7 with pub at -1" do
      map = CBOR.decode(COSE::Key::AKP.new(alg: -50, pub: "pub".b).serialize)

      expect(map).to eq(1 => 7, 3 => -50, -1 => "pub".b)
    end
  end

  describe "COSE::Key.deserialize" do
    it "returns an AKP key" do
      key = COSE::Key.deserialize(CBOR.encode(1 => 7, 3 => -48, -1 => "pub".b))

      expect(key).to be_a(COSE::Key::AKP)
      expect(key.alg).to eq(-48)
      expect(key.pub).to eq("pub".b)
    end
  end

  [["ML-DSA-44", -48], ["ML-DSA-65", -49], ["ML-DSA-87", -50]].each do |name, alg|
    describe name do
      it "round trips an OpenSSL key through COSE::Key" do
        pkey = generate(name)

        cose_key = COSE::Key.deserialize(COSE::Key.serialize(pkey))

        expect(cose_key).to be_a(COSE::Key::AKP)
        expect(cose_key.alg).to eq(alg)
        expect(cose_key.pub).to eq(pkey.raw_public_key)
        expect(cose_key.to_pkey.raw_public_key).to eq(pkey.raw_public_key)
      end

      it "verifies a signature through COSE::Algorithm" do
        pkey = generate(name)
        message = "message".b
        signature = pkey.sign(nil, message)
        cose_key = COSE::Key.from_pkey(pkey)
        algorithm = COSE::Algorithm.find(alg)

        expect(algorithm.name).to eq(name)
        expect(algorithm.verify(cose_key, signature, message)).to eq(true)
        expect { algorithm.verify(cose_key, signature, "other".b) }
          .to raise_error(COSE::Error, "Signature verification failed")
      end

      it "rejects a key of another parameter set" do
        other = COSE::Key::AKP::PARAMETER_SETS.keys.find { |a| a != alg }
        cose_key = COSE::Key.from_pkey(generate(COSE::Key::AKP::PARAMETER_SETS[other]))

        expect { COSE::Algorithm.find(alg).verify(cose_key, "sig".b, "message".b) }
          .to raise_error(COSE::Error, "Incompatible key for signature verification")
      end
    end
  end
end
