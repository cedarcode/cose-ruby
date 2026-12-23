# frozen_string_literal: true

require "cose/encrypt"
require "cose/recipient"

RSpec.describe "COSE::Encrypt" do
  context ".deserialize" do
    before do
      cbor = create_security_message(
        { 1 => 2 },
        { 3 => 4 },
        "ciphertext".b,
        [
          [CBOR.encode({ 5 => 6 }), { 6 => 7 }, "ciphertextA".b],
          [CBOR.encode({ 8 => 9 }), { 10 => 11 }, "ciphertextB".b]
        ],
        cbor_tag: 96
      )

      @encrypt = COSE::Encrypt.deserialize(cbor)
    end

    it "returns protected headers" do
      expect(@encrypt.protected_headers).to eq(1 => 2)
    end

    it "returns unprotected headers" do
      expect(@encrypt.unprotected_headers).to eq(3 => 4)
    end

    it "returns the recipients" do
      expect(@encrypt.recipients.size).to eq(2)
      expect(@encrypt.recipients.all? { |s| s.is_a?(COSE::Recipient) }).to be_truthy
    end

    it "supports nested recipients" do
      nested_recipient = [CBOR.encode({ 1 => 2 }), { 3 => 4 }, "ciphertextB".b]
      cbor = create_security_message(
        {},
        {},
        "ciphertext".b,
        [["".b, { 1 => -29 }, "ciphertextA".b, [nested_recipient]]],
        cbor_tag: 96
      )

      recipient = COSE::Encrypt.deserialize(cbor).recipients.first

      expect(recipient.ciphertext).to eq("ciphertextA".b)
      expect(recipient.recipients.size).to eq(1)
      expect(recipient.recipients.first.protected_headers).to eq(1 => 2)
      expect(recipient.recipients.first.ciphertext).to eq("ciphertextB".b)
    end

    it "raises if the CBOR tag is not the COSE_Encrypt one" do
      cbor = create_security_message({}, {}, "ciphertext".b, [], cbor_tag: 16)

      expect { COSE::Encrypt.deserialize(cbor) }.to raise_error(COSE::Error, "Invalid CBOR tag")
    end
  end

  context ".deserialize with the COSE WG examples" do
    wg_examples("{aes-{ccm,gcm,wrap},chacha-poly,ecdh-{direct,wrap},hkdf-hmac-sha}-examples/*.json") do |example|
      next unless example["input"]["enveloped"]

      it "parses #{example['title']}" do
        encrypt = COSE::Encrypt.deserialize(hex_to_bytes(example["output"]["cbor"]))

        expect(encrypt.recipients.size).to eq(example["input"]["enveloped"]["recipients"].size)
        expect(encrypt.recipients).to all(be_a(COSE::Recipient))
      end
    end
  end
end
