(in-package :cleek)

;; TODOs:
;; * suite for performance testing so you can optimize things more easily. [in progress]
;; * "learn" new zeek log formats. this honestly isn't super important since you're mostly working with :zeek logs.
;; * JIT optimize three sets of compiled functions: essentially make commonly used columns are extracted once and shared
;;   across the three compiled functions.
;; * you can't do something like (or @@col1 @@col2) as a filter, because of the truthy-parse-func. think about what you'd
;;   need to ignore exactly to make that doable.
;; * make (setf @@colname ...) work. i guess you'll need to know what to map it to though?
;; * update README with examples. [in progress]
;; * make it so you can just DROP-LINE for any failures moving forward?

(defvar *debug-compiled-functions* nil)
(defvar *common-filters-and-mutators-path* #P"~/.config/cleek/common-filters-and-mutators.lisp")
(defvar *common-filters-and-mutators* nil)
(defun init-common-filters-and-mutators ()
  (when (probe-file *common-filters-and-mutators-path*)
    ;; SBCL's LOAD of a source file compiles each form unless told to
    ;; interpret it.
    (let (#+sbcl (sb-ext:*evaluator-mode* :interpret))
      (load *common-filters-and-mutators-path* :verbose nil))))

;;; Filters and mutators arrive as Lisp forms at run time.  They used to be
;;; handed to COMPILE.  Here they become closures instead: each form turns
;;; into a function of the log that calls the functions made for its
;;; subforms.  That covers what filters are overwhelmingly made of (column
;;; references, function calls, AND, OR, IF, SETF of a column), and anything
;;; else goes to the evaluator, which is slow but complete.  Nothing here
;;; needs the compiler to be in the image.

(defun interpret (lambda-form)
  "A function for LAMBDA-FORM made by the evaluator, never the compiler."
  #+sbcl (let ((sb-ext:*evaluator-mode* :interpret))
           (eval lambda-form))
  #-sbcl (eval lambda-form))

(defun sequence-closure (forms)
  "A function of the log that evaluates FORMS in order, as PROGN would."
  (let ((closures (mapcar #'closure-for forms)))
    (case (length closures)
      (0 (lambda (log) (declare (ignore log)) nil))
      (1 (first closures))
      (t (lambda (log)
           (let (value)
             (dolist (closure closures value)
               (setf value (funcall (the function closure) log)))))))))

(defun call-closure (operator arguments)
  "A function of the log that calls the function named OPERATOR on ARGUMENTS."
  (if (and (eq operator 'get-value)
           (eq (first arguments) 'log)
           (keywordp (second arguments))
           (member (third arguments) '(t nil))
           (null (cdddr arguments)))
      ;; A column reference: by far the most common form, so it gets a direct
      ;; call rather than one through the symbol.
      (let ((field (second arguments))
            (fully-parsed? (third arguments)))
        (lambda (log) (get-value log field fully-parsed?)))
      ;; The function is looked up when called, not now: a mutator may define
      ;; the function it goes on to use.
      (let ((arguments (mapcar #'closure-for arguments)))
        (macrolet ((arg (n) `(funcall (the function (nth ,n arguments)) log)))
          (case (length arguments)
            (0 (lambda (log) (declare (ignore log)) (funcall operator)))
            (1 (let ((a (first arguments)))
                 (declare (function a))
                 (lambda (log) (funcall operator (funcall a log)))))
            (2 (let ((a (first arguments)) (b (second arguments)))
                 (declare (function a b))
                 (lambda (log) (funcall operator (funcall a log) (funcall b log)))))
            (3 (let ((a (first arguments)) (b (second arguments)) (c (third arguments)))
                 (declare (function a b c))
                 (lambda (log)
                   (funcall operator (funcall a log) (funcall b log) (funcall c log)))))
            (t (lambda (log)
                 (apply operator (loop for n below (length arguments)
                                       collect (arg n))))))))))

(defun setf-closure (place value)
  "A function of the log that stores the value of the form VALUE in PLACE."
  (let ((value-closure (closure-for value)))
    (declare (function value-closure))
    (cond ((and (consp place)
                (eq (first place) 'get-value)
                (eq (second place) 'log)
                (keywordp (third place))
                (member (fourth place) '(t nil))
                (null (cddddr place)))
           (let ((field (third place))
                 (fully-parsed? (fourth place)))
             (lambda (log)
               (setf (get-value log field fully-parsed?) (funcall value-closure log)))))
          (t
           ;; SETF of anything else expands into forms with bindings.
           (interpret `(lambda (log) (declare (ignorable log)) (setf ,place ,value)))))))

(defun closure-for (form)
  "A function of one argument, the log, that returns what FORM evaluates to
with LOG bound to that argument.  LOG is the only variable FORM may use
freely; a form that binds its own is evaluated whole."
  (flet ((interpreted ()
           (interpret `(lambda (log) (declare (ignorable log)) ,form)))
         (constant (value)
           (lambda (log) (declare (ignore log)) value)))
    (cond ((eq form 'log) #'identity)
          ((or (keywordp form) (member form '(t nil))) (constant form))
          ((symbolp form)
           (multiple-value-bind (expansion expanded?) (macroexpand-1 form)
             (if expanded?
                 (closure-for expansion)
                 ;; A global variable, read each time.
                 (lambda (log) (declare (ignore log)) (symbol-value form)))))
          ((atom form) (constant form))
          ((not (symbolp (first form))) (interpreted))
          (t
           (destructuring-bind (operator &rest arguments) form
             (case operator
               (quote (constant (first arguments)))
               (function
                (let ((name (first arguments)))
                  (if (or (symbolp name)
                          (and (consp name) (eq (first name) 'setf)))
                      (lambda (log) (declare (ignore log)) (fdefinition name))
                      (interpreted))))
               (load-time-value
                (constant (funcall (the function (closure-for (first arguments))) nil)))
               (the (closure-for (second arguments)))
               (progn (sequence-closure arguments))
               (if
                (destructuring-bind (test then &optional else) arguments
                  (let ((test (closure-for test))
                        (then (closure-for then))
                        (else (closure-for else)))
                    (declare (function test then else))
                    (lambda (log)
                      (if (funcall test log) (funcall then log) (funcall else log))))))
               (and
                (let ((tests (mapcar #'closure-for arguments)))
                  (lambda (log)
                    (let ((value t))
                      (dolist (test tests value)
                        (unless (setf value (funcall (the function test) log))
                          (return nil)))))))
               (or
                (let ((tests (mapcar #'closure-for arguments)))
                  (lambda (log)
                    (dolist (test tests nil)
                      (let ((value (funcall (the function test) log)))
                        (when value (return value)))))))
               ((when unless)
                (let ((test (closure-for (first arguments)))
                      (body (sequence-closure (rest arguments)))
                      (wanted (eq operator 'when)))
                  (declare (function test body))
                  (lambda (log)
                    (when (eq wanted (and (funcall test log) t))
                      (funcall body log)))))
               (cond
                 (let ((clauses (loop for (test . body) in arguments
                                      collect (cons (closure-for test)
                                                    (and body (sequence-closure body))))))
                   (lambda (log)
                     (loop for (test . body) in clauses
                           for value = (funcall (the function test) log)
                           when value
                             return (if body (funcall (the function body) log) value)))))
               (setf
                (let ((setters (loop for (place value) on arguments by #'cddr
                                     collect (setf-closure place value))))
                  (lambda (log)
                    (let (value)
                      (dolist (setter setters value)
                        (setf value (funcall (the function setter) log)))))))
               (t
                (cond ((special-operator-p operator) (interpreted))
                      ((macro-function operator) (closure-for (macroexpand-1 form)))
                      (t
                       ;; A compiler macro is how a library does work once
                       ;; instead of per call (CL-PPCRE:SCAN builds its
                       ;; scanner that way), so it gets its chance, as long
                       ;; as what it returns is still a plain call.
                       (let* ((expander (compiler-macro-function operator))
                              (expansion (if expander
                                             (funcall *macroexpand-hook* expander form nil)
                                             form)))
                         (if (and (not (eq expansion form))
                                  (consp expansion)
                                  (symbolp (first expansion))
                                  (not (special-operator-p (first expansion)))
                                  (not (macro-function (first expansion))))
                             (closure-for expansion)
                             (call-closure operator arguments))))))))))))

(defun with-line-restarts (function)
  "FUNCTION, a function of the log, with restarts to drop or keep the line it
fails on."
  (declare (function function))
  (lambda (log)
    (restart-case (funcall function log)
      (drop-line () :report (lambda (stream)
                              (format stream "DROP-LINE: \"~a\"" (zeek-line log))) nil)
      (keep-line () t))))

(defun foo (log)
  ;; # assembly generated
  ;; optimized, save accesses: 60 bytes
  ;; unoptimized, save accesses: 76 bytes
  ;; optimized, nosave: 248 bytes
  ;; unoptimized, nosave: 256 bytes
  (declare (optimize (speed 3) (debug 0) (space 0) (compilation-speed 0)))
  #+or (AND (GET-VALUE LOG :ID.ORIG_H NIL) (GET-VALUE LOG :ID.ORIG_H NIL)
            (GET-VALUE LOG :ID.ORIG_H NIL) (GET-VALUE LOG :ID.ORIG_H NIL)
            (GET-VALUE LOG :ID.ORIG_H NIL))
  (let ((val (get-value log :id.orig_h)))
    (AND val val val val val)))

(defun ensure-fully-parsed-non-nil-func (full-columns)
  (when full-columns
    (let ((filters (cons 'and (mapcar (lambda (c) `(get-value log ,(or-nickname c) t)) full-columns))))
      (values (with-line-restarts (closure-for filters))
              filters))))

(defun cat-logs-string (output-file output-format mutator-expr filter-expr &rest input-files)
  (multiple-value-bind (mutator-func mutator-columns mutator-full-columns mutators) (compile-runtime-mutators mutator-expr)
    (multiple-value-bind (filter-func filter-columns filter-full-columns filters) (compile-runtime-filters filter-expr)
      (multiple-value-bind (ensure-truthy-parse-func ensure-filters)
          (ensure-fully-parsed-non-nil-func (union mutator-full-columns filter-full-columns))
        (let ((columns (union mutator-columns filter-columns)))
          (when *debug-compiled-functions*
            (format t "# fully parsed column filter~%~s~%" ensure-filters)
            (format t "~%# mutators~%~s~%" mutators)
            (format t "~%# filters~%~s~%" filters)
            (return-from cat-logs-string))
          ;; Byte-mode engine (zeek TSV → zeek TSV only); NIL means it
          ;; declined and we fall through to the normal engine.
          (when (and *byte-mode*
                     (cat-logs-bytes output-file output-format
                                     ensure-truthy-parse-func mutator-func filter-func
                                     columns filters mutators
                                     (or input-files (list "/dev/stdin"))))
            (return-from cat-logs-string))
          (with-open-file (out output-file :direction :output :if-exists :supersede)
            (when (zerop (length input-files))
              (push "/dev/stdin" input-files))
            (loop for in-path in input-files do
              (with-zeek-log (zeek-log in-path columns)
                (when (eq output-format :input-format)
                  (setf output-format (zeek-format zeek-log)))
                (write-zeek-header zeek-log out output-format)
                (loop while (zeek-line zeek-log)
                      when (or (null ensure-truthy-parse-func)
                               (funcall ensure-truthy-parse-func zeek-log))
                        do (when mutator-func
                             (funcall mutator-func zeek-log))
                           (when (or (null filter-func)
                                     (funcall filter-func zeek-log))
                             (write-zeek-log-line zeek-log out output-format))
                      do (next-record zeek-log))))
            (when (eq output-format :zeek)
              (format out (format nil "#close~a~~a~%" *zeek-field-separator*)
                      (timestamp-to-zeek-open-close-string (local-time:now))))))))))

(defun cat-logs-string-multi (output-file &rest input-files)
  (with-open-file (out output-file :direction :output :if-exists :supersede)
    (with-zeek-logs (zeek-log input-files)
      (format out "~{~a~^~%~}~%" (zeek-raw-header zeek-log))
      (loop while (zeek-line zeek-log)
            do (write-line (zeek-line zeek-log) out)
               (next-record zeek-log)))
    (format out (format nil "#close~a~~a~%" *zeek-field-separator*)
            (timestamp-to-zeek-open-close-string (local-time:now)))))

(defun perf-test (&optional (output-format :zeek) (filter-expr "t") (path #P"~/tmp/test2.log"))
  (cat-logs-string path output-format filter-expr #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_00:00:00-01:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_01:00:00-02:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_02:00:00-03:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_03:00:00-04:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_04:00:00-05:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_05:00:00-06:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_06:00:00-07:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_07:00:00-08:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_08:00:00-09:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_09:00:00-10:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_10:00:00-11:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_11:00:00-12:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_12:00:00-13:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_13:00:00-14:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_14:00:00-15:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_15:00:00-16:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_16:00:00-17:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_17:00:00-18:00:00-0500.log" #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_18:00:00-19:00:00-0500.log"))
    ;;(cat-logs-string path output-format filter-func columns #P"~/code/cleek/data/homenet-uncompressed/conn_20241106_18:00:00-19:00:00-0500.log")))

;; TODO: performance isn't _too_ bad. if we are only filtering, and r/w JSON, we're already ~3x faster than the
;; equivalent `cat log | jq 'select(.field) == "val"` if we just filter and ~2x faster if we have to reconstruct the
;; line from the map. that said, it is still quite a bit slower than parsing from the zeek logs (~7x slower). maybe try
;; JSOWN and JSOON to see what kind of boost you get there? beyond that, getting the typed output correct when
;; converting is the higher priority for now. JSOON prob only improves things on x86. but see if JSOWN is generating
;; SIMD instructions because if so, you could copy what's there to JZON maybe?
(defun perf-test-json (&optional (output-format :json) (filter-expr "t") (path #P"~/tmp/test2.log"))
  (cat-logs-string path output-format filter-expr #P"~/code/cleek/data/json/homenet-uncompressed.log"))

(defparameter *nicknames*
  '((:o_h . :id.orig_h)
    (:r_h . :id.resp_h)
    (:o_p . :id.orig_p)
    (:r_p . :id.resp_p)
    (:q . :query)))

(defun or-nickname (column)
  (or (ax:assoc-value *nicknames* column) column))

(defun column? (symbol)
  (and (symbolp symbol) (char= #\@ (char (symbol-name symbol) 0))))

(defun fully-parsed-column? (symbol)
  (and (column? symbol) (char= #\@ (char (symbol-name symbol) 1))))

(defun column->keyword (symbol)
  (when (column? symbol)
    (intern (str:trim-left (symbol-name symbol) :char-bag "@") :keyword)))

(defun update-columns (form)
  ;; (eq form 'line) didn't work and i don't know why...
  (cond ((and (symbolp form)
              (string= "LINE" (symbol-name form))) '(zeek-line log))
        ((column? form) (let ((keyword (column->keyword form)))
                          `(get-value log ,(or-nickname keyword) ,(fully-parsed-column? form))))
        ((atom form) (or (ax:assoc-value *common-filters-and-mutators* form)
                         form))
        (t (cons (update-columns (car form))
                 (update-columns (cdr form))))))

(define-condition runtime-expression-has-no-columns (error)
  ((expression :initarg :expression
               :initform nil
               :reader expression))
  (:documentation "Runtime filter or mutator does not contain any @columns or LINE."))

;; messy but it works
(defun expand-columns (filters &optional columns full-columns)
  (flet ((extract-columns (form)
           (let ((all-columns (remove-if-not #'column? (ax:flatten form))))
             (values (remove-duplicates (mapcar #'or-nickname (mapcar #'column->keyword all-columns)))
                     (remove-duplicates (mapcar #'or-nickname (mapcar #'column->keyword
                                                                      (remove-if-not #'fully-parsed-column? all-columns)))))))
         (has-line? (form)
           (and (consp form)
                (or (member 'line form)
                    (member '(zeek-line log) form :test #'equal)))))
    (multiple-value-bind (new-columns new-full-columns) (extract-columns filters)
      (let ((new-filters (update-columns filters)))
        ;; If we did not see any columns in the first expansion and
        (when (and (null (or columns full-columns new-columns new-full-columns))
                   ;; we did not see any on the next round (to accomodate for COMMON-FILTERS-AND-MUTATORS, then the
                   ;; provided form does not contain any columns.
                   (null (extract-columns new-filters))
                   (not (or (has-line? filters) (has-line? new-filters))))
          (error 'runtime-expression-has-no-columns :expression filters))
        (if (or (has-line? filters)
                (and columns
                     ;; We only need to converge on COLUMNS since FULL-COLUMNS is a subset of COLUMNS.
                     (null (set-exclusive-or columns (union columns new-columns)))))
            (values new-filters columns full-columns)
            (expand-columns new-filters (union columns new-columns) (union full-columns new-full-columns)))))))

;; From https://lispcookbook.github.io/cl-cookbook/error_handling.html#defining-restarts-restart-case
(defun prompt-new-value (prompt)
  (format *query-io* prompt)
  (force-output *query-io*)
  (list (read *query-io*)))

;; TODO: guard against filters without any @columns?
(defun compile-runtime-filters (s)
  (when s
    (restart-case
        (let ((raw-filters (with-input-from-string (in s)
                             (read in nil))))
          (multiple-value-bind (filters columns full-columns) (expand-columns raw-filters)
            (values (with-line-restarts (closure-for filters))
                    columns
                    full-columns
                    filters)))
      (set-new-filter (filter)
        :report "Enter a new filter"
        :interactive (lambda () (prompt-new-value "Please enter a new filter: "))
        (compile-runtime-filters filter))
      (remove-filter ()
        :report "Remove filter"
        nil))))

(defun update-setters (form)
  "Turns a form of a unary function call where the name is suffixed by a ! into a series of SETFs where the column is changed to the return value of the function call. e.g.,

CLEEK> (update-setters '(anonip! @o_h @r_h))
(SETF @O_H (ANONIP @O_H)
      @R_H (ANONIP @R_H))

Primarily used anonymize IPs and hash fields with ANONIP and HASH."
  (flet ((setter? (fun)
           (and (symbolp fun) (str:ends-with? "!" (symbol-name fun))))
         (fun-name-from-setter (setter)
           (let ((s (symbol-name setter)))
             (intern (str:substring 0 (1- (length s)) s)))))
    (cond ((and (consp form) (setter? (car form)))
           `(setf ,@(loop for field in (cdr form) append `(,field (,(fun-name-from-setter (car form)) ,field)))))
          ((atom form) form)
          (t (cons (update-setters (car form))
                   (update-setters (cdr form)))))))

;; SETF is a macro that needs to be expanded _after_ we update the columns, otherwise it won't use the SETF function for
;; GET-VALUE.
(defun compile-runtime-mutators (s)
  (when s
    (restart-case
        ;; Read all forms in mutator string and wrap in PROGN.
        (flet ((read-all-progn (stream)
                 (let ((forms (loop for form = (read stream nil)
                                    while form collect form)))
                   (push 'progn forms))))
          (let* ((raw-mutators (with-input-from-string (in s)
                                 (read-all-progn in))))
            (multiple-value-bind (mutators columns full-columns) (expand-columns (update-setters raw-mutators))
              (values (closure-for mutators)
                      columns
                      full-columns
                      mutators))))
      (set-new-mutator (mutator)
        :report "Enter a new mutator"
        :interactive (lambda () (prompt-new-value "Please enter a new mutator: "))
        (compile-runtime-mutators mutator))
      (remove-mutator ()
        :report "Remove mutator"
        nil))))

(defun cat/options ()
  (list (clingon:make-option :string
                             :description "Output file"
                             :short-name #\o
                             :long-name "output-file"
                             :initial-value "/dev/stdout"
                             :key :output)
        (clingon:make-option :choice
                             :description "Output format"
                             :short-name #\f
                             :long-name "output-format"
                             :items '("zeek" "json" "input-format")
                             :initial-value "input-format"
                             :key :format)
        (clingon:make-option :string
                             :description "Filter expression"
                             :short-name #\x
                             :long-name "filter"
                             :initial-value nil
                             :key :filter-expr)
        (clingon:make-option :string
                             :description "Mutator expression"
                             :short-name #\m
                             :long-name "mutator"
                             :initial-value nil
                             :key :mutator-expr)
        (clingon:make-option :boolean/true
                             :description "Debug compiled functions"
                             :short-name #\d
                             :long-name "debug-compiled-functions"
                             :initial-value nil
                             :key :debug-compiled-functions)
        (clingon:make-option :boolean/true
                             :description "Non-interactive mode (drop all lines with errors)"
                             :short-name #\n
                             :long-name "non-interactive-mode"
                             :initial-value nil
                             :key :non-interactive-mode)
        (clingon:make-option :boolean/true
                             :description "Byte-mode engine (experimental; zeek TSV in/out only, falls back otherwise)"
                             :short-name #\B
                             :long-name "byte-mode"
                             :initial-value nil
                             :key :byte-mode)))

(defun cat/handler (cmd)
  (in-package :cleek)
  (na:enable-ip-syntax)
  (cl-interpol:enable-interpol-syntax)
  (let ((args (clingon:command-arguments cmd))
        (output-file (clingon:getopt cmd :output))
        (format (string->keyword (clingon:getopt cmd :format)))
        (filter-expr (clingon:getopt cmd :filter-expr))
        (mutator-expr (clingon:getopt cmd :mutator-expr))
        (*debug-compiled-functions* (clingon:getopt cmd :debug-compiled-functions))
        (*byte-mode* (clingon:getopt cmd :byte-mode))
        (non-interactive-mode? (clingon:getopt cmd :non-interactive-mode)))
    (init-common-filters-and-mutators)
    (handler-bind ((error (lambda (condition) (if non-interactive-mode?
                                             (if (find-restart 'drop-line condition)
                                                 (invoke-restart 'drop-line)
                                                 (format *error-output* "Failed to proceed automatically. Exiting...~%"))
                                             (invoke-debugger condition)))))
      (handler-case
          (apply #'cat-logs-string output-file format mutator-expr filter-expr args)
        ;; Still doesn't build on ECL due to not being able to find ASDF/SYSTEM::FIND-SYSTEM even if i add "asdf" to the
        ;; :depends-on bit of my DEFSYSTEM call. Seem similar to
        ;; https://www.reddit.com/r/Common_Lisp/comments/hicmyt/error_with_uiop_running_ecl_application_built_by/ in
        ;; that weird things happen based on the order. If I put "asdf" before "str" it complains about not being able
        ;; to find "str" component. /shrugs
        ;;((or end-of-file #+sbcl sb-int:broken-pipe) nil)
        ;;
        ;; if you handle END-OF-FILE here, it prevents the RESTART-CASE in the COMPILE-RUNTIME-* functions from being
        ;; able to handle the restarts. unsure why.
        #+sbcl (sb-int:broken-pipe nil)
        ;; If there's a debugger error, after aborting SIMPLE-FILE-ERROR is raised again. This let's a user immediately
        ;; exit after running into an error.
        #+sbcl (sb-int:simple-file-error nil)))))

(defun cat/command ()
  (clingon:make-command
   :name "cleek"
   :version "0.18.0"
   :usage "[ZEEK-LOG]..."
   :description "Concatenate, filter, and convert Zeek logs"
   :handler #'cat/handler
   :options (cat/options)))

(defun main ()
  (let ((app (cat/command)))
    ;; NB: LispWorks seems to require manually passing in the args to work.
    (clingon:run app (cdr (uiop:raw-command-line-arguments)))))
