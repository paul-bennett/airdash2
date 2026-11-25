{-# LANGUAGE TemplateHaskell #-}
{-# OPTIONS_GHC -Wno-missing-export-lists -Wno-unused-top-binds #-}

module GeneratedBindings where

import Network.Radius'.TH

$(generateDictionaryBindings "../proto-dict/dictionaries/radius/dictionary")
