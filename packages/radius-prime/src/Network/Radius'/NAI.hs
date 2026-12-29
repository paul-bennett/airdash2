{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.NAI
-- Description : RFC 7542 Network Access Identifier parser, normaliser, and formatter
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure parser, canonicaliser, and proxy routing helper for RFC 7542 Network
-- Access Identifiers, including privacy NAIs (@\@realm@), bare usernames, and
-- single- or multi-hop @!@-decorated roaming NAIs.
module Network.Radius'.NAI
  ( NAI (..)
  , NAIError (..)
  , parseNai
  , normaliseNai
  , normalizeNai
  , formatNai
  , naiRoutingRealm
  , stripDecoration
  ) where

import Data.ByteString qualified as BS
import Data.Char (GeneralCategory (..), generalCategory, isAlphaNum, isAscii, isControl, isSpace, toLower)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE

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
  deriving stock (Eq, Ord, Show)

-- | Validation errors returned by 'parseNai'.
data NAIError
  = NAIEmpty
  -- ^ Input string was empty.
  | NAITooLong !Int
  -- ^ UTF-8 byte length exceeded the RFC 7542 limit of 253 octets.
  | NAIControlChar
  -- ^ Input contained an ASCII/Unicode control or BIDI/format character.
  | NAIMultipleAtSigns
  -- ^ Input contained more than one @\@@ separator.
  | NAIInvalidUsername !Text
  -- ^ Username portion contained forbidden characters (whitespace, @\\@, @\@@, @!@, or controls).
  | NAIInvalidRealm !Text
  -- ^ Realm failed DNS-label syntax or length validation.
  | NAIEmptyDecoration
  -- ^ Decorated NAI contained an empty @!@-delimited realm segment.
  deriving stock (Eq, Show)

-- | Parse a UTF-8 NAI according to RFC 7542 §2.2 (including §2.7 decorated NAIs and bare usernames).
-- Legacy RFC 4282 backslash escaping is strictly rejected per RFC 7542 §2.2.
parseNai :: Text -> Either NAIError NAI
parseNai raw
  | T.null raw = Left NAIEmpty
  | BS.length (TE.encodeUtf8 raw) > 253 = Left (NAITooLong (BS.length (TE.encodeUtf8 raw)))
  | T.any isDisallowedControl raw = Left NAIControlChar
  | otherwise =
      case splitAtSingle raw of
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
  | T.any isInvalidUsernameChar u = Left (NAIInvalidUsername u)
  | otherwise = Right (Just u)
  where
    isInvalidUsernameChar c =
      c == '\\'
        || c == '@'
        || c == '!'
        || isSpace c
        || isDisallowedControl c
        || isForbiddenUnicodeCategory c

splitAtSingle :: Text -> Either NAIError (Text, Maybe Text)
splitAtSingle txt =
  case T.splitOn "@" txt of
    [prefixPart] -> Right (prefixPart, Nothing)
    [prefixPart, realmPart] -> Right (prefixPart, Just realmPart)
    _ -> Left NAIMultipleAtSigns

isDisallowedControl :: Char -> Bool
isDisallowedControl c = isControl c || generalCategory c == Format

isForbiddenUnicodeCategory :: Char -> Bool
isForbiddenUnicodeCategory c =
  case generalCategory c of
    Control -> True
    Format -> True
    Space -> True
    LineSeparator -> True
    ParagraphSeparator -> True
    Surrogate -> True
    PrivateUse -> True
    NotAssigned -> True
    _ -> False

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
      | otherwise =
          not (isSpace c)
            && not (isForbiddenUnicodeCategory c)
            && c /= '\x3002' -- Ideographic full stop
            && c /= '\xFF0E' -- Fullwidth full stop
            && c /= '\xFF61' -- Halfwidth ideographic full stop

-- | Normalise an NAI per RFC 7542 §2.4 (lowercasing ASCII realm labels while preserving username case).
normaliseNai :: NAI -> NAI
normaliseNai nai =
  let home' = lowerAsciiRealm <$> naiHomeRealm nai
      visited' = map lowerAsciiRealm (naiVisitedRealms nai)
      n' = nai {naiHomeRealm = home', naiVisitedRealms = visited'}
   in n' {naiRaw = formatNai n'}

-- | US-spelling alias for 'normaliseNai'.
normalizeNai :: NAI -> NAI
normalizeNai = normaliseNai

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
