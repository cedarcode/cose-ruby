# frozen_string_literal: true

require "cose/encrypt0"

RSpec.describe "COSE::Encrypt0" do
  context ".deserialize" do
    before do
      cbor = create_security_message({ 1 => 10 }, { 5 => "init-vector".b }, "ciphertext".b, cbor_tag: 16)

      @encrypt0 = COSE::Encrypt0.deserialize(cbor)
    end

    it "returns protected headers" do
      expect(@encrypt0.protected_headers).to eq(1 => 10)
    end

    it "returns unprotected headers" do
      expect(@encrypt0.unprotected_headers).to eq(5 => "init-vector".b)
    end

    it "returns the ciphertext" do
      expect(@encrypt0.ciphertext).to eq("ciphertext".b)
    end

    it "raises if the CBOR tag is not the COSE_Encrypt0 one" do
      cbor = create_security_message({ 1 => 10 }, {}, "ciphertext".b, cbor_tag: 17)

      expect { COSE::Encrypt0.deserialize(cbor) }.to raise_error(COSE::Error, "Invalid CBOR tag")
    end

    it "supports untagged messages" do
      cbor = CBOR.encode([CBOR.encode({ 1 => 10 }), {}, "ciphertext".b])

      expect(COSE::Encrypt0.deserialize(cbor).ciphertext).to eq("ciphertext".b)
    end
  end
end
