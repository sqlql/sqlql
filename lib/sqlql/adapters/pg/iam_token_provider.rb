# frozen_string_literal: true

require "openssl"
require "uri"

module SQLQL
  module Adapters
    module Pg
      # Thread-safe short-lived IAM DB authentication token cache with
      # pre-expiry refresh for Outbound WIF passwordless PostgreSQL connections
      # (AWS RDS IAM Auth, Google Cloud SQL IAM Auth, Azure Entra ID).
      class IamTokenProvider
        def initialize(fetcher:, ttl_seconds: 900, refresh_margin_seconds: 60, clock: nil)
          @fetcher = fetcher
          @ttl_seconds = ttl_seconds
          @refresh_margin_seconds = refresh_margin_seconds
          @clock = clock || -> { Time.now.to_i }
          @cached_token = nil
          @expires_at = 0
          @mutex = Mutex.new
        end

        def token
          @mutex.synchronize do
            now = @clock.call
            if @cached_token.nil? || now >= (@expires_at - @refresh_margin_seconds)
              @cached_token = @fetcher.call
              @expires_at = now + @ttl_seconds
            end
            @cached_token
          end
        end

        def call
          token
        end

        def invalidate!
          @mutex.synchronize do
            @cached_token = nil
            @expires_at = 0
          end
        end
      end

      # Pure-Ruby AWS RDS / Aurora PostgreSQL IAM Auth SigV4 presigned token
      # generator (zero AWS SDK dependency).
      class AwsRdsTokenBuilder
        def initialize(
          host:,
          region:,
          username:,
          access_key_id:,
          secret_access_key:,
          port: 5432,
          session_token: nil,
          expires_in: 900,
          clock: nil
        )
          @host = host
          @port = port
          @region = region
          @username = username
          @access_key_id = access_key_id
          @secret_access_key = secret_access_key
          @session_token = session_token
          @expires_in = expires_in
          @clock = clock || -> { Time.now.utc }
        end

        def call
          now = @clock.call.utc
          amz_date = now.strftime("%Y%m%dT%H%M%SZ")
          date_stamp = now.strftime("%Y%m%d")
          credential_scope = "#{date_stamp}/#{@region}/rds-db/aws4_request"
          host_header = "#{@host}:#{@port}"

          params = {
            "Action" => "connect",
            "DBUser" => @username,
            "X-Amz-Algorithm" => "AWS4-HMAC-SHA256",
            "X-Amz-Credential" => "#{@access_key_id}/#{credential_scope}",
            "X-Amz-Date" => amz_date,
            "X-Amz-Expires" => @expires_in.to_s,
            "X-Amz-SignedHeaders" => "host"
          }
          params["X-Amz-Security-Token"] = @session_token unless @session_token.nil? || @session_token.empty?

          canonical_query = params.keys.sort.map { |k| "#{aws_encode(k)}=#{aws_encode(params[k])}" }.join("&")
          canonical_headers = "host:#{host_header}\n"
          payload_hash = OpenSSL::Digest::SHA256.hexdigest("")

          canonical_request = [
            "GET",
            "/",
            canonical_query,
            canonical_headers,
            "host",
            payload_hash
          ].join("\n")

          string_to_sign = [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            OpenSSL::Digest::SHA256.hexdigest(canonical_request)
          ].join("\n")

          signing_key = derive_signing_key(date_stamp)
          signature = OpenSSL::HMAC.hexdigest("SHA256", signing_key, string_to_sign)

          "#{host_header}/?#{canonical_query}&X-Amz-Signature=#{signature}"
        end

        private

        def derive_signing_key(date_stamp)
          k_date = hmac("AWS4#{@secret_access_key}", date_stamp)
          k_region = hmac(k_date, @region)
          k_service = hmac(k_region, "rds-db")
          hmac(k_service, "aws4_request")
        end

        def hmac(key, data)
          OpenSSL::HMAC.digest("SHA256", key, data)
        end

        def aws_encode(str)
          URI.encode_www_form_component(str.to_s).gsub("+", "%20").gsub("%7E", "~")
        end
      end

      # Google Cloud SQL IAM DB Auth token provider wrapper (Cloud Run / GKE WIF).
      class GoogleCloudSqlTokenBuilder
        def initialize(token_fetcher:)
          @token_fetcher = token_fetcher
        end

        def call
          @token_fetcher.call
        end
      end

      # Azure PostgreSQL Flexible Server Entra ID / Managed Identity token wrapper.
      class AzureEntraTokenBuilder
        SCOPE = "https://ossrdbms-aad.database.windows.net/.default"

        def initialize(token_fetcher:)
          @token_fetcher = token_fetcher
        end

        def call
          @token_fetcher.call(SCOPE)
        end
      end
    end
  end
end
