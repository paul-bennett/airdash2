{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.ProtoDict.Parser
-- Description : Megaparsec parser for FreeRADIUS-style dictionary files
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure parser turning FreeRADIUS-compatible dictionary source text into raw
-- 'Network.ProtoDict.Types.DictDecl' AST declarations, supporting standard,
-- VSA, RFC 6929 extended/EVS/TLV, @$INCLUDE@, and @VALUE@ directives.
module Network.ProtoDict.Parser
  ( parseDictionaryText
  , parseDataTypeSpec
  , parseVendorFormat
  ) where

import Data.Char (isSpace)
import Data.Maybe (catMaybes)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Void (Void)
import Data.Word (Word32)
import Network.ProtoDict.Types
import Text.Megaparsec
import Text.Megaparsec.Char
import Text.Megaparsec.Char.Lexer qualified as L

type Parser = Parsec Void Text

-- | Parse FreeRADIUS-style dictionary source text into raw declarations.
parseDictionaryText :: FilePath -> Text -> Either DictError [DictDecl]
parseDictionaryText fp src =
  case parse (pFile <* eof) fp src of
    Left err -> Left (DictParseError fp (errorBundlePretty err))
    Right decls -> Right decls

pFile :: Parser [DictDecl]
pFile = catMaybes <$> many pLine

pLine :: Parser (Maybe DictDecl)
pLine = do
  notFollowedBy eof
  hSpace
  mDecl <-
    choice
      [ Nothing <$ pCommentOrEmpty
      , Just <$> pDecl
      ]
  hSpace
  _ <- optional pLineComment
  voidEolOrEof
  pure mDecl

pCommentOrEmpty :: Parser ()
pCommentOrEmpty =
  lookAhead (voidEolOrEof <|> pLineComment)

pLineComment :: Parser ()
pLineComment = do
  _ <- char '#'
  _ <- takeWhileP (Just "comment") (\c -> c /= '\n' && c /= '\r')
  pure ()

voidEolOrEof :: Parser ()
voidEolOrEof = (() <$ eol) <|> eof

hSpace :: Parser ()
hSpace = () <$ takeWhileP (Just "horizontal whitespace") isHSpace

hSpace1 :: Parser ()
hSpace1 = () <$ takeWhile1P (Just "horizontal whitespace") isHSpace

isHSpace :: Char -> Bool
isHSpace c = c == ' ' || c == '\t'

pToken :: Parser Text
pToken = takeWhile1P (Just "token") (\c -> not (isSpace c) && c /= '#')

pDecl :: Parser DictDecl
pDecl = do
  kw <- pToken
  case T.toUpper kw of
    "$INCLUDE" -> do
      hSpace1
      DeclInclude . T.unpack <$> pToken
    "$INCLUDE-" -> do
      hSpace1
      DeclOptionalInclude . T.unpack <$> pToken
    "VENDOR" -> pVendor
    "BEGIN-VENDOR" -> pBeginVendor
    "END-VENDOR" -> do
      hSpace1
      DeclEndVendor <$> pToken
    "BEGIN-TLV" -> do
      hSpace1
      DeclBeginTlv <$> pToken
    "END-TLV" -> do
      hSpace1
      DeclEndTlv <$> pToken
    "ATTRIBUTE" -> pAttribute
    "VALUE" -> pValue
    "DEFINE" -> pDefine
    other -> fail ("Unknown dictionary directive: " <> T.unpack other)

pVendor :: Parser DictDecl
pVendor = do
  hSpace1
  name <- pToken
  hSpace1
  vid <- pWord32
  mFmt <- optional (try (hSpace1 *> pFormatToken))
  let fmt = maybe defaultVendorFormat id mFmt
  pure (DeclVendor name vid fmt)

pFormatToken :: Parser VendorFormat
pFormatToken = do
  tok <- pToken
  either fail pure (parseVendorFormat tok)

-- | Parse a vendor format flag such as @format=2,1@ or @format=1,1,c@.
parseVendorFormat :: Text -> Either String VendorFormat
parseVendorFormat raw =
  case T.stripPrefix "format=" (T.toLower raw) of
    Nothing -> Left ("Expected format=t,l[,c], got: " <> T.unpack raw)
    Just rest ->
      case T.splitOn "," rest of
        [tStr, lStr] -> do
          t <- parseTypeWidth tStr
          l <- parseLenWidth lStr
          Right (VendorFormat t l False)
        [tStr, lStr, cStr] -> do
          t <- parseTypeWidth tStr
          l <- parseLenWidth lStr
          if l == 0
            then Left ("Continuation flag requires non-zero length width in format: " <> T.unpack raw)
            else case cStr of
              "c" -> Right (VendorFormat t l True)
              _ -> Left ("Invalid continuation flag: " <> T.unpack cStr)
        _ -> Left ("Invalid format specification: " <> T.unpack raw)
  where
    parseTypeWidth s =
      case parseStrictDecimal s of
        Just 1 -> Right 1
        Just 2 -> Right 2
        Just 4 -> Right 4
        _ -> Left ("Unsupported vendor type width (must be 1, 2, or 4): " <> T.unpack s)

    parseLenWidth s =
      case parseStrictDecimal s of
        Just 0 -> Right 0
        Just 1 -> Right 1
        Just 2 -> Right 2
        Just 4 -> Right 4
        _ -> Left ("Unsupported vendor length width (must be 0, 1, 2, or 4): " <> T.unpack s)

parseStrictDecimal :: Text -> Maybe Int
parseStrictDecimal t
  | T.null t || not (T.all isAsciiDigit t) = Nothing
  | otherwise =
      let val = T.foldl' (\acc c -> acc * 10 + fromIntegral (fromEnum c - fromEnum '0')) (0 :: Integer) t
       in if val <= fromIntegral (maxBound :: Int)
            then Just (fromIntegral val)
            else Nothing
  where
    isAsciiDigit c = c >= '0' && c <= '9'

pBeginVendor :: Parser DictDecl
pBeginVendor = do
  hSpace1
  name <- pToken
  mParent <- optional (try (hSpace1 *> pParentOpt))
  pure (DeclBeginVendor name mParent)

pParentOpt :: Parser Text
pParentOpt = do
  tok <- pToken
  case T.stripPrefix "parent=" tok of
    Just p | not (T.null p) -> pure p
    _ -> fail ("Expected parent=<attr>, got: " <> T.unpack tok)

pAttribute :: Parser DictDecl
pAttribute = do
  hSpace1
  name <- pToken
  hSpace1
  oid <- pOidPath
  hSpace1
  tyTok <- pToken
  (dt, mFixLen) <- either fail pure (parseDataTypeSpec tyTok)
  flagToks <- many (try (hSpace1 *> pToken))
  flags <- either fail pure (parseFlags flagToks)
  let dt' = if flagConcat flags && dt == DtOctets then DtConcat else dt
  pure (DeclAttribute name oid dt' mFixLen flags)

pOidPath :: Parser OidPath
pOidPath = sepBy1 pWord32 (char '.')

pValue :: Parser DictDecl
pValue = do
  hSpace1
  attrN <- pToken
  hSpace1
  valN <- pToken
  hSpace1
  DeclValue attrN valN <$> pInteger

pDefine :: Parser DictDecl
pDefine = do
  hSpace1
  k <- pToken
  hSpace1
  DeclDefine k <$> pToken

pWord32 :: Parser Word32
pWord32 = do
  n <- pUnsignedInteger
  if n <= fromIntegral (maxBound :: Word32)
    then pure (fromIntegral n)
    else fail ("Number out of Word32 range: " <> show n)

pUnsignedInteger :: Parser Integer
pUnsignedInteger =
  choice
    [ try (string' "0x" *> L.hexadecimal)
    , L.decimal
    ]

pInteger :: Parser Integer
pInteger = L.signed (pure ()) pUnsignedInteger

-- | Parse a FreeRADIUS / RFC 8044 data type token with optional fixed length @[N]@,
-- e.g. @octets[16]@ or @string@.
parseDataTypeSpec :: Text -> Either String (DataType, Maybe Int)
parseDataTypeSpec raw = do
  let (basePart, rest) = T.break (== '[') raw
  mLen <-
    if T.null rest
      then Right Nothing
      else
        case T.stripPrefix "[" rest >>= T.stripSuffix "]" of
          Just numTxt ->
            case parseStrictDecimal numTxt of
              Just n | n > 0 -> Right (Just n)
              _ -> Left ("Invalid fixed length specification: " <> T.unpack raw)
          Nothing -> Left ("Malformed fixed length bracket: " <> T.unpack raw)
  dt <- parseDataType basePart
  Right (dt, mLen)

parseDataType :: Text -> Either String DataType
parseDataType raw =
  case T.toLower raw of
    "integer" -> Right DtInteger
    "uint32" -> Right DtInteger
    "integer64" -> Right DtInteger64
    "uint64" -> Right DtInteger64
    "enum" -> Right DtEnum
    "date" -> Right DtTime
    "time" -> Right DtTime
    "string" -> Right DtText
    "text" -> Right DtText
    "octets" -> Right DtOctets
    "concat" -> Right DtConcat
    "abinary" -> Right DtOctets
    "ifid" -> Right DtIfId
    "ipaddr" -> Right DtIPv4Addr
    "ipv4addr" -> Right DtIPv4Addr
    "ipv6addr" -> Right DtIPv6Addr
    "ipv4prefix" -> Right DtIPv4Prefix
    "ipv6prefix" -> Right DtIPv6Prefix
    "tlv" -> Right DtTlv
    "vsa" -> Right DtVsa
    "extended" -> Right DtTlv
    "long-extended" -> Right DtTlv
    "evs" -> Right DtEvs
    "byte" -> Right DtByte
    "uint8" -> Right DtByte
    "short" -> Right DtShort
    "uint16" -> Right DtShort
    "signed" -> Right DtSigned
    "int32" -> Right DtSigned
    "ether" -> Right DtEther
    "combo-ip" -> Right DtComboIp
    other -> Left ("Unknown attribute data type: " <> T.unpack other)

parseFlags :: [Text] -> Either String AttrFlags
parseFlags toks =
  let parts = concatMap (filter (not . T.null) . T.splitOn ",") toks
   in foldl step (Right defaultAttrFlags) parts
  where
    step (Left err) _ = Left err
    step (Right fl) tok =
      case T.toLower tok of
        "has_tag" -> Right fl {flagHasTag = True}
        "concat" -> Right fl {flagConcat = True}
        "virtual" -> Right fl {flagVirtual = True}
        "array" -> Right fl {flagArray = True}
        "encrypt=0" -> Right fl {flagEncrypt = EncryptNone}
        "encrypt=1" -> Right fl {flagEncrypt = EncryptUserPassword}
        "encrypt=2" -> Right fl {flagEncrypt = EncryptTunnelPassword}
        "encrypt=3" -> Right fl {flagEncrypt = EncryptAscend}
        "abinary" -> Right fl
        "key" -> Right fl
        "internal" -> Right fl
        _ ->
          if "encrypt=" `T.isPrefixOf` T.toLower tok
            then Left ("Unsupported encrypt method flag: " <> T.unpack tok)
            else Left ("Unknown attribute flag: " <> T.unpack tok)
