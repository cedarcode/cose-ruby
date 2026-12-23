# frozen_string_literal: true

require "cose/error"

module COSE
  module Algorithm
    class Base
      attr_reader :id, :name

      def initialize(id, name)
        @id = id
        @name = name
      end

      def verify(*)
        raise(COSE::Error, "Algorithm '#{name}' can't be used to verify signatures")
      end

      def mac(*)
        raise(COSE::Error, "Algorithm '#{name}' can't be used to compute MACs")
      end
    end
  end
end
