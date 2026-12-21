# frozen_string_literal: true

require "cose/key/base"
require "openssl"

module COSE
  module Key
    # Algorithm Key Pair (AKP) key, as used by the ML-DSA signature algorithms.
    # See https://www.rfc-editor.org/rfc/rfc9964.html
    class AKP < Base
      LABEL_PUB = -1
      LABEL_PRIV = -2

      KTY_AKP = 7

      # COSE algorithm id => OpenSSL name of the ML-DSA parameter set
      PARAMETER_SETS = {
        -48 => "ML-DSA-44",
        -49 => "ML-DSA-65",
        -50 => "ML-DSA-87",
      }.freeze

      attr_reader :pub, :priv

      def self.enforce_type(map)
        if map[LABEL_KTY] != KTY_AKP
          raise "Not an AKP key"
        end
      end

      # COSE algorithm id => OID of the ML-DSA parameter set, see RFC 9881
      OIDS = {
        -48 => "2.16.840.1.101.3.4.3.17",
        -49 => "2.16.840.1.101.3.4.3.18",
        -50 => "2.16.840.1.101.3.4.3.19",
      }.freeze

      # The COSE algorithm id of an OpenSSL ML-DSA key, or nil for any other key. OpenSSL::PKey::PKey#oid does not
      # work for ML-DSA keys, so this reads the algorithm out of the SubjectPublicKeyInfo.
      def self.alg_from_pkey(pkey)
        oid = OpenSSL::ASN1.decode(pkey.public_to_der).value.first.value.first.oid

        OIDS.key(oid)
      rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, NoMethodError
        nil
      end

      # Only the public key is carried over, the private key stays in the OpenSSL object.
      def self.from_pkey(pkey)
        alg = alg_from_pkey(pkey) || raise("Unsupported AKP key #{pkey.class}")

        new(alg: alg, pub: pkey.raw_public_key)
      end

      def self.keyword_arguments_for_initialize(map)
        { pub: map[LABEL_PUB], priv: map[LABEL_PRIV] }
      end

      def initialize(pub: nil, priv: nil, **keyword_arguments)
        super(**keyword_arguments)

        if !alg
          raise ArgumentError, "Required alg is missing"
        elsif !PARAMETER_SETS.key?(alg)
          raise ArgumentError, "Unsupported AKP alg #{alg}"
        elsif !pub && !priv
          raise ArgumentError, "pub and priv cannot be missing simultaneously"
        end

        @pub = pub
        @priv = priv
      end

      def map
        super.merge(LABEL_KTY => KTY_AKP, LABEL_PUB => pub, LABEL_PRIV => priv).compact
      end

      def parameter_set
        PARAMETER_SETS.fetch(alg)
      end

      def to_pkey
        raise COSE::Error, "AKP key without pub cannot be converted to an OpenSSL key" unless pub

        OpenSSL::PKey.new_raw_public_key(parameter_set, pub)
      rescue OpenSSL::PKey::PKeyError, ArgumentError, NoMethodError => e
        raise COSE::Error, "ML-DSA is not supported by this OpenSSL or the key is invalid: #{e.message}"
      end
    end
  end
end
