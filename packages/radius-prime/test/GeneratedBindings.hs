{-# LANGUAGE TemplateHaskell #-}
{-# OPTIONS_GHC -Wno-missing-export-lists -Wno-unused-top-binds #-}

module GeneratedBindings where

import Network.Radius'.TH

$(generateDictionaryBindings "../protocol-dictionary/dictionaries/radius/dictionary")
