(in-package cl-user)

(load-all-patches)

(require "asdf")

(let ((quicklisp-init (merge-pathnames "quicklisp/setup.lisp" (user-homedir-pathname))))
  (when (probe-file quicklisp-init)
    (load quicklisp-init)))

(set-default-character-element-type 'character)

(asdf:load-system :cleek)

;;; Level 5 is the most aggressive delivery LispWorks offers.  cleek reads,
;;; compiles and loads Lisp at run time (-x, -m and the common filters file),
;;; so most of what level 5 would strip has to be named and kept below.
;;;
;;; CLEEK_DELIVERY_LEVEL=0..5 overrides the level.
;;; CLEEK_KEEP_DEBUGGER=0 drops the TTY debugger, which saves a further ~5.6MB
;;; but means an error without -n exits instead of offering DROP-LINE and
;;; KEEP-LINE.
(defparameter *cleek-delivery-level*
  (parse-integer (or (lw:environment-variable "CLEEK_DELIVERY_LEVEL") "5")))

(defparameter *cleek-keep-debugger*
  (not (equal (lw:environment-variable "CLEEK_KEEP_DEBUGGER") "0")))

;;; Packages whose exported functions a filter or mutator may call.  The
;;; treeshaker only keeps what compiled code references, and nothing in the
;;; image references a function the user has yet to type.
(defparameter *cleek-filter-packages*
  '("STR" "CL-PPCRE" "NETADDR" "LOCAL-TIME" "ALEXANDRIA" "COM.INUOE.JZON"
    "CL-DNS" "CL-TLD" "SPLIT-SEQUENCE"))

;;; Once the treeshaker has run, the compiler misreads what is left of each
;;; function's argument information and warns that correct calls to functions
;;; with optional arguments have the wrong argument count.  With the debugger
;;; kept those warnings are printed to stdout, into the log being written.
(defun main-without-argument-count-warnings ()
  (handler-bind ((warning
                   (lambda (c)
                     (when (and (typep c 'simple-condition)
                                (stringp (simple-condition-format-control c))
                                (search "wrong number of arguments"
                                        (simple-condition-format-control c)))
                       (muffle-warning c)))))
    (cleek:main)))

(compile 'main-without-argument-count-warnings)

(apply #'deliver
       ;; The treeshaker first runs at level 2.
       (if (>= *cleek-delivery-level* 2)
           'main-without-argument-count-warnings
           #'cleek:main)
       "bin/cleek.lw"
       *cleek-delivery-level*
       :editor-style :emacs
       ;; From level 1, COMPILE is replaced by the interpreter unless this is
       ;; NIL: filters still work, but run 3-4x slower.
       :redefine-compiler-p nil
       ;; The reader, evaluator, source loader and macroexpander that reading
       ;; and compiling a filter, and loading the common filters file, need.
       :keep-lisp-reader t
       :keep-eval t
       :keep-load-function :full
       :keep-macros t
       ;; Filters are read in the CLEEK package and may use any of it.
       :never-shake-packages '("CLEEK")
       ;; IRONCLAD is kept as a package because MAKE-HMAC finds its digest
       ;; with FIND-SYMBOL; nothing else refers to the symbol SHA256.
       :packages-to-keep (append '("CLEEK" "IRONCLAD") *cleek-filter-packages*)
       :packages-to-keep-externals (cons "COMMON-LISP" *cleek-filter-packages*)
       :keep-symbols '(ironclad:sha256)
       ;; Level 5 renames every symbol to "Dummy Symbol Name", which leaves
       ;; the reader unable to find any of them.
       :packages-to-keep-symbol-names :all
       ;; clingon exits --help and --version by signalling its own condition,
       ;; and cl-ppcre signals its own too; deleting condition classes turns
       ;; both into errors.
       :condition-deletion-action nil
       ;; The rest of COMMON-LISP that level 5 removes.  These cost almost
       ;; nothing next to the compiler: 0.2MB for the pretty printer and
       ;; nothing measurable for the other two.
       :keep-pretty-printer t
       :keep-package-manipulation t
       :print-circle t
       (when *cleek-keep-debugger*
         ;; :KEEP-DEBUG-MODE also turns function names back on, which nothing
         ;; here needs.
         '(:keep-debug-mode t
           :keep-function-name nil)))
