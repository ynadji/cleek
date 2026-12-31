#+sb-core-compression
(defmethod asdf:perform ((o asdf:image-op) (c asdf:system))
  (uiop:dump-image (asdf:output-file o c)
                   :executable t
                   :compression t))

(asdf:defsystem cleek
  ;; polaroid (https://github.com/ynadji/polaroid) treeshakes the image
  ;; before it is saved; see :deliver below.
  :defsystem-depends-on ("polaroid")
  :class "polaroid:system"
  :serial t
  :description "A Zeek log manipulation CLI tool."
  :author "Yacin Nadji <yacin@defmacro.cc>"
  :license "MIT"
  :depends-on ("str" "uiop" "alexandria" "cl-ppcre" "cl-tld" "netaddr" "cl-dns" "com.inuoe.jzon" "local-time" "clingon" "split-sequence" "cl-interpol" "ironclad")
  :components ((:file "packages")
               (:file "types")
               (:file "io")
               (:file "bio")
               (:file "helpers")
               (:file "main"))
  :build-operation "polaroid:deliver-op"
  :build-pathname "bin/cleek"
  :entry-point "cleek:main"
  ;; cleek reads, compiles and loads Lisp at run time (-x, -m and the common
  ;; filters file), so what a filter may call has to be named here: nothing
  ;; in the image refers to a function the user has yet to type.  The lists
  ;; match the ones deliver.lisp gives LispWorks.
  :deliver (;; Level 2 is the highest that keeps the compiler.  It drops
            ;; function names from backtraces, the names of characters, and
            ;; every encoding but UTF-8, Latin-1 and ASCII; Zeek logs are
            ;; UTF-8.
            :level 2
            ;; Filters are read in the CLEEK package and may use any of it.
            :keep-packages ("CLEEK")
            ;; Packages whose exported functions a filter or mutator may call.
            :keep-externals ("COMMON-LISP" "STR" "CL-PPCRE" "NETADDR"
                             "LOCAL-TIME" "ALEXANDRIA" "COM.INUOE.JZON"
                             "CL-DNS" "CL-TLD" "SPLIT-SEQUENCE")
            ;; IRONCLAD:MAKE-HMAC finds its digest with FIND-SYMBOL.
            :keep-symbols ("IRONCLAD:SHA256")
            ;; Filters read structures through their accessors, never with
            ;; SLOT-VALUE.
            :structure-info nil
            ;; Unicode character names and the public suffix list: read from
            ;; data files, pure ASCII, and never modified.
            :base-strings ("CL-UNICODE" "CL-TLD"))
  :in-order-to ((test-op (test-op :cleek/tests))))

(asdf:defsystem :cleek/tests
  :author "Yacin Nadji <yacin@defmacro.cc>"
  :license "MIT"
  :depends-on ("cleek" "fiveam" "str")
  :components ((:file "tests"))
  :perform (test-op (o c) (loop for suite in '(#:tests #:types #:end-to-end)
                                do (symbol-call :fiveam '#:run!
                                                (uiop:find-symbol* suite '#:cleek/tests)))))
