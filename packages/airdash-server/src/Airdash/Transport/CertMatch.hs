{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.CertMatch
-- Description : Pure X.509 client-certificate identity extraction and ClientDef matching
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure, zero-network X.509 peer leaf certificate identity matching for RadSec
-- (RFC 6614) 't:ClientDef' authorisation: Subject Common Name (OID @2.5.4.3@),
-- SubjectAlternativeName (@dNSName@ with RFC 6125 single-label leading
-- wildcards, @uniformResourceIdentifier@, and @iPAddress@), and normalised
-- SHA-256 DER leaf certificate fingerprints.
module Airdash.Transport.CertMatch
  ( -- * Certificate Identity Extraction & Normalisation
    normaliseSha256Fingerprint
  , normalizeSha256Fingerprint
  , certSha256Fingerprint
  , extractCertCommonNames
  , extractCertSanDns
  , extractCertSanUris
  , extractCertSanIps
  , parseIpOctets

    -- * Pure Matching & Validation
  , dnsNameMatchesPattern
  , validateCertMatchConfig
  , certMatchesConfig
  , matchClientCertWith
  ) where

import Crypto.Hash (Digest, SHA256 (..), hashWith)
import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.List (find)
import Data.Maybe (mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Text.Encoding.Error (lenientDecode)
import Data.X509 qualified as X509
import Network.Radius'.Types (IPv4 (..), IPv6 (..), RadiusProtocolVersion (..), parseIPv4, parseIPv6)
import Airdash.Types

-- | Normalise a user-supplied SHA-256 certificate fingerprint string into a
-- canonical 64-character lowercase hexadecimal string.
-- Accepts optional leading @\"sha256:\"@ prefix (case-insensitive) and optional
-- @\':\'@ or whitespace separators.
normaliseSha256Fingerprint :: Text -> Either Text Text
normaliseSha256Fingerprint raw =
  let stripped0 = T.strip raw
      stripped =
        case T.stripPrefix "sha256:" (T.toLower stripped0) of
          Just rest -> rest
          Nothing -> T.toLower stripped0
      cleaned = T.filter (\c -> c /= ':' && c /= ' ' && c /= '\t') stripped
      isLowerHex c = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
   in if T.length cleaned == 64 && T.all isLowerHex cleaned
        then Right cleaned
        else Left ("Invalid SHA-256 certificate fingerprint (expected 64 hex chars): '" <> raw <> "'")

-- | US-spelling alias for 'normaliseSha256Fingerprint'.
normalizeSha256Fingerprint :: Text -> Either Text Text
normalizeSha256Fingerprint = normaliseSha256Fingerprint

-- | Compute the canonical lowercase 64-character hexadecimal SHA-256
-- fingerprint of a DER-encoded 'X509.SignedCertificate' (matching
-- @openssl x509 -fingerprint -sha256@).
certSha256Fingerprint :: X509.SignedCertificate -> Text
certSha256Fingerprint signedCert =
  let derBytes = X509.encodeSignedObject signedCert
      digest :: Digest SHA256
      digest = hashWith SHA256 derBytes
   in T.pack (show digest)

-- | Extract all Subject Common Name (OID @2.5.4.3@) values from an X.509 'X509.Certificate'.
extractCertCommonNames :: X509.Certificate -> [Text]
extractCertCommonNames cert =
  [ TE.decodeUtf8With lenientDecode (X509.getCharacterStringRawData cs)
  | (oid, cs) <- X509.getDistinguishedElements (X509.certSubjectDN cert)
  , oid == [2, 5, 4, 3]
  ]

extractSanNames :: X509.Certificate -> [X509.AltName]
extractSanNames cert =
  case X509.extensionGetE (X509.certExtensions cert) :: Maybe (Either String X509.ExtSubjectAltName) of
    Just (Right (X509.ExtSubjectAltName names)) -> names
    _ -> []

-- | Extract all @SubjectAlternativeName@ @dNSName@ entries from an X.509 'X509.Certificate'.
extractCertSanDns :: X509.Certificate -> [Text]
extractCertSanDns cert =
  [ T.pack s
  | X509.AltNameDNS s <- extractSanNames cert
  ]

-- | Extract all @SubjectAlternativeName@ @uniformResourceIdentifier@ entries from an X.509 'X509.Certificate'.
extractCertSanUris :: X509.Certificate -> [Text]
extractCertSanUris cert =
  [ T.pack s
  | X509.AltNameURI s <- extractSanNames cert
  ]

-- | Extract all @SubjectAlternativeName@ @iPAddress@ raw 4-byte (IPv4) or
-- 16-byte (IPv6) network-order octets from an X.509 'X509.Certificate'.
extractCertSanIps :: X509.Certificate -> [ByteString]
extractCertSanIps cert =
  [ bs
  | X509.AltNameIP bs <- extractSanNames cert
  ]

-- | Parse an IPv4 or IPv6 literal (with optional surrounding IPv6 brackets)
-- into raw 4-byte or 16-byte network-order octets matching 'X509.AltNameIP'.
parseIpOctets :: Text -> Maybe ByteString
parseIpOctets raw =
  let txt = T.strip raw
   in case parseIPv4 txt of
        Just (IPv4 w) ->
          Just $
            BS.pack
              [ fromIntegral (shiftR w 24)
              , fromIntegral (shiftR w 16)
              , fromIntegral (shiftR w 8)
              , fromIntegral w
              ]
        Nothing ->
          case parseIPv6 txt of
            Just (IPv6 bs) -> Just bs
            Nothing -> Nothing

-- | Match a DNS name against an exact case-insensitive hostname or an RFC 6125
-- single-label leading wildcard pattern (e.g., @\"*.partner.example\"@ matches
-- @\"rad1.partner.example\"@ but not @\"partner.example\"@ or
-- @\"a.b.partner.example\"@).
dnsNameMatchesPattern :: Text -> Text -> Bool
dnsNameMatchesPattern rawPat rawHost =
  let pat = T.toLower (T.strip rawPat)
      host = T.toLower (T.strip rawHost)
   in if T.null pat || T.null host
        then False
        else case T.stripPrefix "*." pat of
          Just suffix
            | T.null suffix || "*" `T.isInfixOf` suffix || "." `T.isPrefixOf` suffix -> False
            | otherwise ->
                let (lbl, rest) = T.breakOn "." host
                 in not (T.null lbl) && rest == "." <> suffix
          Nothing ->
            not ("*" `T.isInfixOf` pat) && pat == host

-- | Validate a 't:CertMatchConfig' at configuration load/reload time:
-- rejects empty matchers, malformed SHA-256 fingerprints, invalid IPv4/IPv6
-- SAN addresses, invalid wildcard DNS patterns, and empty strings.
validateCertMatchConfig :: CertMatchConfig -> Either Text ()
validateCertMatchConfig cm
  | isCertMatchEmpty cm =
      Left "cert_match must specify at least one identity criterion (subject_cn, san_dns, san_uri, san_ip, or sha256)"
  | any (T.null . T.strip) (cmSubjectCn cm) =
      Left "cert_match subject_cn entries must be non-empty"
  | any (T.null . T.strip) (cmSanUri cm) =
      Left "cert_match san_uri entries must be non-empty"
  | otherwise = do
      mapM_ validateDnsPat (cmSanDns cm)
      mapM_ validateIpEntry (cmSanIp cm)
      mapM_ (fmap (const ()) . normaliseSha256Fingerprint) (cmSha256 cm)
  where
    validateDnsPat raw =
      let p = T.strip raw
       in if T.null p
            then Left "cert_match san_dns entries must be non-empty"
            else case T.stripPrefix "*." p of
              Just suffix
                | T.null suffix || "*" `T.isInfixOf` suffix || "." `T.isPrefixOf` suffix || "." `T.isSuffixOf` suffix ->
                    Left ("Invalid cert_match san_dns wildcard pattern: '" <> raw <> "'")
                | otherwise -> Right ()
              Nothing
                | "*" `T.isInfixOf` p ->
                    Left ("Invalid cert_match san_dns pattern (only leading '*.' wildcards are allowed): '" <> raw <> "'")
                | otherwise -> Right ()

    validateIpEntry raw =
      case parseIpOctets raw of
        Just _ -> Right ()
        Nothing -> Left ("Invalid cert_match san_ip address: '" <> raw <> "'")

-- | Evaluate whether a verified X.509 leaf 'X509.SignedCertificate' satisfies
-- all configured criteria in a 't:CertMatchConfig' (logical AND across
-- non-empty fields, logical OR within each list). Returns @False@ for an empty
-- 't:CertMatchConfig'.
certMatchesConfig :: CertMatchConfig -> X509.SignedCertificate -> Bool
certMatchesConfig cm signedCert
  | isCertMatchEmpty cm = False
  | otherwise =
      let cert = X509.getCertificate signedCert
          cnOk =
            null (cmSubjectCn cm)
              || let cns = extractCertCommonNames cert
                  in any (\pat -> pat `elem` cns) (cmSubjectCn cm)
          dnsOk =
            null (cmSanDns cm)
              || let dnsNames = extractCertSanDns cert
                  in any (\pat -> any (dnsNameMatchesPattern pat) dnsNames) (cmSanDns cm)
          uriOk =
            null (cmSanUri cm)
              || let uris = extractCertSanUris cert
                  in any (\pat -> pat `elem` uris) (cmSanUri cm)
          ipOk =
            null (cmSanIp cm)
              || let certIps = extractCertSanIps cert
                     wantIps = mapMaybe parseIpOctets (cmSanIp cm)
                  in any (`elem` certIps) wantIps
          shaOk =
            null (cmSha256 cm)
              || let actualFp = certSha256Fingerprint signedCert
                  in any (\rawFp -> normaliseSha256Fingerprint rawFp == Right actualFp) (cmSha256 cm)
       in cnOk && dnsOk && uriOk && ipOk && shaOk

-- | Match an incoming RADIUS peer (and optional verified RadSec leaf
-- certificate) against configured 't:ClientDef' entries using the supplied
-- IP/CIDR matcher @addrMatch spec peerHost@.
--
-- Semantics:
--
--   * 't:ClientDef's with 'cdCertMatch' = @Just _@ **never** match UDP, TCP, or
--     unauthenticated RadSec peers without a client certificate.
--   * On 'TransportRadSec' with a verified leaf certificate, cert-specific
--     't:ClientDef's are checked first (requiring **both** @addrMatch@ and
--     'certMatchesConfig'), falling back to IP-only 't:ClientDef's (@cdCertMatch
--     = Nothing@) in declaration order.
matchClientCertWith ::
  (Text -> Text -> Bool) ->
  [ClientDef] ->
  Maybe X509.SignedCertificate ->
  PeerAddr ->
  TransportKind ->
  ListenerRole ->
  Maybe RequestContext
matchClientCertWith addrMatch clients mLeafCert peer transport role =
  case (transport, mLeafCert) of
    (TransportRadSec, Just leafCert) ->
      let certMatched =
            find
              ( \c ->
                  case cdCertMatch c of
                    Just cm -> addrMatch (cdAddress c) (paHost peer) && certMatchesConfig cm leafCert
                    Nothing -> False
              )
              clients
       in case certMatched of
            Just c -> Just (RequestContext c peer transport role Radius10 False)
            Nothing -> matchIpOnly
    _ -> matchIpOnly
  where
    matchIpOnly =
      fmap (\c -> RequestContext c peer transport role Radius10 False) $
        find (\c -> maybe True (const False) (cdCertMatch c) && addrMatch (cdAddress c) (paHost peer)) clients
