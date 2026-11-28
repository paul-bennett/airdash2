{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.NAI
-- Description : RFC 7542 Network Access Identifier parser, normalizer, and formatter
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure parser, canonicalizer, and proxy routing helper for RFC 7542 Network
-- Access Identifiers, including privacy NAIs (@\@realm@), bare usernames, and
-- single- or multi-hop @!@-decorated roaming NAIs.
module Network.Radius'.NAI
  ( NAI (..)
  , NAIError (..)
  , parseNai
  , normalizeNai
  , formatNai
  , naiRoutingRealm
  , stripDecoration
  ) where

import Data.ByteString qualified as BS
import Data.Char (isAlphaNum, isAscii, isControl, toLower)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import GHC.Generics (Generic)

-- | RFC 7542 Network Access Identifier supporting @user\@realm@, @\@realm@,
-- bare @user@, and single/multi-hop decorated NAIs (@homerealm!user\@visitedrealm@).
data NAI = NAI
  { naiUsername :: !(Maybe Text)
  -- ^ Username component; 'Nothing' for realm-only privacy NAIs (e.g., @\@example.com@).
  , naiHomeRealm :: !(Maybe Text)
  -- ^ Ultimate home realm; 'Nothing' for bare usernames without a realm.
  , naiVisitedRealms :: ![Text]
  -- ^ Outer routing realms ordered outermost-first. Empty for undecorated NAIs.
  , naiDecorated :: !Bool
  -- ^ 'True' when the NAI carried at least one @!@ decoration prefix.
  , naiRaw :: !Text
  -- ^ Original (or re-formatted) wire text representation.
  }
  deriving stock (Eq, Ord, Show, Generic)

-- | Validation errors returned by 'parseNai'.
data NAIError
  = NAIEmpty
  -- ^ Input string was empty.
  | NAITooLong !Int
  -- ^ UTF-8 byte length exceeded the RFC 7542 limit of 253 octets.
  | NAIControlChar
  -- ^ Input contained an ASCII/Unicode control character.
  | NAIMultipleAtSigns
  -- ^ Input contained more than one unescaped @\@@ separator.
  | NAIInvalidUsername !Text
  -- ^ Username portion contained forbidden whitespace or control characters.
  | NAIInvalidRealm !Text
  -- ^ Realm failed DNS-label syntax or length validation.
  | NAIEmptyDecoration
  -- ^ Decorated NAI contained an empty @!@-delimited realm segment.
  deriving stock (Eq, Show)

-- | Parse a UTF-8 NAI according to RFC 7542 (including §2.7 decorated NAIs and bare usernames).
parseNai :: Text -> Either NAIError NAI
parseNai raw
  | T.null raw = Left NAIEmpty
  | BS.length (TE.encodeUtf8 raw) > 253 = Left (NAITooLong (BS.length (TE.encodeUtf8 raw)))
  | T.any isControl raw = Left NAIControlChar
  | otherwise =
      case splitUnescapedAt raw of
        Left err -> Left err
        Right (prefixPart, Nothing) -> do
          mUser <- parseOptionalUsername prefixPart
          case mUser of
            Nothing -> Left NAIEmpty
            Just _ ->
              Right
                NAI
                  { naiUsername = mUser
                  , naiHomeRealm = Nothing
                  , naiVisitedRealms = []
                  , naiDecorated = False
                  , naiRaw = raw
                  }
        Right (prefixPart, Just outerRealmRaw) -> do
          validateRealm outerRealmRaw
          if T.any (== '!') prefixPart
            then parseDecorated raw prefixPart outerRealmRaw
            else do
              mUser <- parseOptionalUsername prefixPart
              Right
                NAI
                  { naiUsername = mUser
                  , naiHomeRealm = Just outerRealmRaw
                  , naiVisitedRealms = []
                  , naiDecorated = False
                  , naiRaw = raw
                  }

parseDecorated :: Text -> Text -> Text -> Either NAIError NAI
parseDecorated raw prefixPart outerRealm =
  case T.splitOn "!" prefixPart of
    [] -> Left NAIEmptyDecoration
    [_] -> Left NAIEmptyDecoration
    parts ->
      let realmParts = init parts
          userPart = last parts
       in if any T.null realmParts
            then Left NAIEmptyDecoration
            else do
              mapM_ validateRealm realmParts
              mUser <- parseOptionalUsername userPart
              case realmParts of
                (homeR : midRealms) ->
                  Right
                    NAI
                      { naiUsername = mUser
                      , naiHomeRealm = Just homeR
                      , naiVisitedRealms = outerRealm : reverse midRealms
                      , naiDecorated = True
                      , naiRaw = raw
                      }
                [] -> Left NAIEmptyDecoration

parseOptionalUsername :: Text -> Either NAIError (Maybe Text)
parseOptionalUsername u
  | T.null u = Right Nothing
  | T.any (\c -> c == ' ' || c == '\t' || isControl c) u = Left (NAIInvalidUsername u)
  | otherwise = Right (Just u)

splitUnescapedAt :: Text -> Either NAIError (Text, Maybe Text)
splitUnescapedAt txt = go 0 False Nothing
  where
    len = T.length txt
    go i escaped found
      | i >= len =
          case found of
            Nothing -> Right (txt, Nothing)
            Just idx -> Right (T.take idx txt, Just (T.drop (idx + 1) txt))
      | escaped = go (i + 1) False found
      | otherwise =
          case T.index txt i of
            '\\' -> go (i + 1) True found
            '@' ->
              case found of
                Nothing -> go (i + 1) False (Just i)
                Just _ -> Left NAIMultipleAtSigns
            _ -> go (i + 1) False found

validateRealm :: Text -> Either NAIError ()
validateRealm realm
  | T.null realm = Left (NAIInvalidRealm realm)
  | BS.length (TE.encodeUtf8 realm) > 253 = Left (NAIInvalidRealm realm)
  | otherwise =
      let labels = T.splitOn "." realm
       in if any (not . validLabel) labels
            then Left (NAIInvalidRealm realm)
            else Right ()

validLabel :: Text -> Bool
validLabel lbl =
  let bsLen = BS.length (TE.encodeUtf8 lbl)
   in bsLen >= 1
        && bsLen <= 63
        && not (T.head lbl == '-' || T.last lbl == '-')
        && T.all validLabelChar lbl
  where
    validLabelChar c
      | isAscii c = isAlphaNum c || c == '-'
      | otherwise = not (isControl c) && c /= '@' && c /= '!' && c /= ' '

-- | Normalize an NAI per RFC 7542 §2.4 (lowercasing ASCII realm labels while preserving username case).
normalizeNai :: NAI -> NAI
normalizeNai nai =
  let home' = lowerAsciiRealm <$> naiHomeRealm nai
      visited' = map lowerAsciiRealm (naiVisitedRealms nai)
      n' = nai {naiHomeRealm = home', naiVisitedRealms = visited'}
   in n' {naiRaw = formatNai n'}

lowerAsciiRealm :: Text -> Text
lowerAsciiRealm = T.map (\c -> if isAscii c then toLower c else c)

-- | Render an 't:NAI' back to its canonical RFC 7542 text representation.
formatNai :: NAI -> Text
formatNai nai =
  let u = maybe "" id (naiUsername nai)
   in case (naiHomeRealm nai, naiVisitedRealms nai) of
        (Nothing, _) -> u
        (Just homeR, []) -> u <> "@" <> homeR
        (Just homeR, outer : innerRev) ->
          let decChain = homeR : reverse innerRev
           in T.intercalate "!" decChain <> "!" <> u <> "@" <> outer

-- | Immediate next-hop routing realm: outermost visited realm if decorated,
-- else the home realm (or 'Nothing' for bare usernames).
naiRoutingRealm :: NAI -> Maybe Text
naiRoutingRealm nai =
  case naiVisitedRealms nai of
    (outer : _) -> Just outer
    [] -> naiHomeRealm nai

-- | Strip one outer layer of @!@ decoration for proxy forwarding.
stripDecoration :: NAI -> NAI
stripDecoration nai =
  case naiVisitedRealms nai of
    [] -> nai
    (_outer : restVisited) ->
      let nextNai =
            nai
              { naiVisitedRealms = restVisited
              , naiDecorated = not (null restVisited)
              }
       in nextNai {naiRaw = formatNai nextNai}
