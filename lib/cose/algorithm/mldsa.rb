# frozen_string_literal: true

require "cose/algorithm/signature_algorithm"
require "cose/error"
require "cose/key/akp"
require "openssl"

module COSE
  module Algorithm
    # ML-DSA (FIPS 204). The message is signed directly, there is no separate hash function.
    # Needs OpenSSL 3.5 or later.
    class MLDSA < SignatureAlgorithm
      private

      def valid_key?(key)
        case key
        when COSE::Key::AKP
          key.alg == id
        when OpenSSL::PKey::PKey
          COSE::Key::AKP.alg_from_pkey(key) == id
        else
          false
        end
      end

      def to_pkey(key)
        case key
        when COSE::Key::AKP
          key.to_pkey
        when OpenSSL::PKey::PKey
          key
        else
          raise(COSE::Error, "Incompatible key for algorithm")
        end
      end

      def valid_signature?(key, signature, verification_data)
        to_pkey(key).verify(nil, signature, verification_data)
      rescue OpenSSL::PKey::PKeyError
        false
      end
    end
  end
end
