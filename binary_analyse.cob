
IDENTIFICATION DIVISION.
PROGRAM-ID. BINARY-ANALYSER.

ENVIRONMENT DIVISION.
INPUT-OUTPUT SECTION.

FILE-CONTROL.

    SELECT INPUT-FILE
        ASSIGN TO WS-FILENAME
        ORGANIZATION IS SEQUENTIAL
        ACCESS MODE IS SEQUENTIAL
        FILE STATUS IS WS-FILE-STATUS.

    SELECT EXIF-ARGS
        ASSIGN TO "exif_args.txt"
        ORGANIZATION IS LINE SEQUENTIAL
        FILE STATUS IS WS-ARGS-STATUS.

    SELECT EXIF-REPORT
        ASSIGN TO "exif_report.json"
        ORGANIZATION IS LINE SEQUENTIAL
        FILE STATUS IS WS-REPORT-STATUS.


DATA DIVISION.
FILE SECTION.

FD INPUT-FILE
    RECORDING MODE IS F
    RECORD CONTAINS 1 CHARACTERS.

01 INPUT-BYTE PIC X.

FD EXIF-ARGS.

01 EXIF-ARG-LINE PIC X(512).

FD EXIF-REPORT.

01 EXIF-REPORT-LINE PIC X(4096).


WORKING-STORAGE SECTION.

01 WS-FILENAME PIC X(256).
01 WS-FILE-STATUS PIC XX.

01 WS-HEADER PIC X(12).
01 WS-BYTES-READ PIC 99 VALUE 0.
01 WS-INDEX PIC 999 VALUE 1.
01 WS-EOF PIC X VALUE "N".

01 WS-FORMAT PIC X(20) VALUE "UNKNOWN".
01 WS-EXTENSION PIC X(16) VALUE SPACES.

01 WS-NAME-LENGTH PIC 999 VALUE 0.
01 WS-DOT-POS PIC 999 VALUE 0.
01 WS-PATH-POS PIC 999 VALUE 0.
01 WS-EXT-LENGTH PIC 999 VALUE 0.

01 WS-MATCH-STATUS PIC X(25)
    VALUE "NOT CHECKED".

01 WS-ARGS-STATUS PIC XX.
01 WS-REPORT-STATUS PIC XX.

01 WS-EXIF-EOF PIC X VALUE "N".

01 WS-SYSTEM-STATUS PIC S9(9) COMP-5 VALUE 0.

01 WS-SYSTEM-COMMAND PIC X(256)
    VALUE "exiftool -a -G1 -s -json -@ exif_args.txt > exif_report.json".


PROCEDURE DIVISION.

MAIN-PROCEDURE.

    DISPLAY "================================"
    DISPLAY "     COBOL BINARY ANALYSER"
    DISPLAY "================================"

    DISPLAY "Enter filename: " WITH NO ADVANCING
    ACCEPT WS-FILENAME

    MOVE FUNCTION LENGTH(
        FUNCTION TRIM(WS-FILENAME)
    ) TO WS-NAME-LENGTH

    DISPLAY " "
    DISPLAY "Attempting to open: "
        FUNCTION TRIM(WS-FILENAME)

    OPEN INPUT INPUT-FILE

    IF WS-FILE-STATUS NOT = "00"
        DISPLAY "ERROR: Unable to open file."
        DISPLAY "File status: " WS-FILE-STATUS
        STOP RUN
    END-IF

    MOVE LOW-VALUES TO WS-HEADER
    MOVE 0 TO WS-BYTES-READ
    MOVE "N" TO WS-EOF

    *> READ FIRST 12 BYTES

    PERFORM VARYING WS-INDEX FROM 1 BY 1
        UNTIL WS-INDEX > 12 OR WS-EOF = "Y"

        READ INPUT-FILE
            AT END
                MOVE "Y" TO WS-EOF
            NOT AT END
                MOVE INPUT-BYTE TO
                    WS-HEADER(WS-INDEX:1)

                ADD 1 TO WS-BYTES-READ
        END-READ

    END-PERFORM

    CLOSE INPUT-FILE

    *> EXTRACT FILE EXTENSION

    MOVE 0 TO WS-DOT-POS
    MOVE 0 TO WS-PATH-POS
    MOVE SPACES TO WS-EXTENSION

    PERFORM VARYING WS-INDEX FROM 1 BY 1
        UNTIL WS-INDEX > WS-NAME-LENGTH

        IF WS-FILENAME(WS-INDEX:1) = "/"
            OR WS-FILENAME(WS-INDEX:1) = X"5C"

            MOVE WS-INDEX TO WS-PATH-POS

        END-IF

        IF WS-FILENAME(WS-INDEX:1) = "."
            MOVE WS-INDEX TO WS-DOT-POS
        END-IF

    END-PERFORM

    IF WS-DOT-POS > WS-PATH-POS

        COMPUTE WS-EXT-LENGTH =
            WS-NAME-LENGTH - WS-DOT-POS

        IF WS-EXT-LENGTH > 0
            AND WS-EXT-LENGTH <= 16

            MOVE FUNCTION UPPER-CASE(
                WS-FILENAME(
                    WS-DOT-POS + 1:WS-EXT-LENGTH
                )
            ) TO WS-EXTENSION

        END-IF
    END-IF

    *> DETECT BINARY SIGNATURE

    EVALUATE TRUE

        WHEN WS-BYTES-READ >= 8
            AND WS-HEADER(1:8) =
                X"89504E470D0A1A0A"

            MOVE "PNG" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 3
            AND WS-HEADER(1:3) =
                X"FFD8FF"

            MOVE "JPEG" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 4
            AND WS-HEADER(1:4) =
                X"47494638"

            MOVE "GIF" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 4
            AND WS-HEADER(1:4) =
                X"25504446"

            MOVE "PDF" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 4
            AND WS-HEADER(1:4) =
                X"504B0304"

            MOVE "ZIP" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 4
            AND WS-HEADER(1:4) =
                X"7F454C46"

            MOVE "ELF" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 2
            AND WS-HEADER(1:2) =
                X"4D5A"

            MOVE "WINDOWS PE/DOS" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 2
            AND WS-HEADER(1:2) =
                X"1F8B"

            MOVE "GZIP" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 6
            AND WS-HEADER(1:6) =
                X"377ABCAF271C"

            MOVE "7-ZIP" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 12
            AND WS-HEADER(1:4) =
                X"52494646"
            AND WS-HEADER(9:4) =
                X"57415645"

            MOVE "WAV" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 4
            AND WS-HEADER(1:4) =
                X"49492A00"

            MOVE "TIFF" TO WS-FORMAT

        WHEN WS-BYTES-READ >= 4
            AND WS-HEADER(1:4) =
                X"4D4D002A"

            MOVE "TIFF" TO WS-FORMAT

        WHEN OTHER
            MOVE "UNKNOWN" TO WS-FORMAT

    END-EVALUATE

    *> COMPARE EXTENSION WITH DETECTED FORMAT

    EVALUATE WS-FORMAT

        WHEN "PNG"

            IF WS-EXTENSION = "PNG"
                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "JPEG"

            IF WS-EXTENSION = "JPG"
                OR WS-EXTENSION = "JPEG"

                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "GIF"

            IF WS-EXTENSION = "GIF"
                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "PDF"

            IF WS-EXTENSION = "PDF"
                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "ZIP"

            IF WS-EXTENSION = "ZIP"
                OR WS-EXTENSION = "DOCX"
                OR WS-EXTENSION = "XLSX"
                OR WS-EXTENSION = "PPTX"
                OR WS-EXTENSION = "JAR"
                OR WS-EXTENSION = "APK"
                OR WS-EXTENSION = "ODT"
                OR WS-EXTENSION = "ODS"
                OR WS-EXTENSION = "ODP"

                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "ELF"

            IF WS-EXTENSION = "ELF"
                OR WS-EXTENSION = "SO"
                OR WS-EXTENSION = "KO"

                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "WINDOWS PE/DOS"

            IF WS-EXTENSION = "EXE"
                OR WS-EXTENSION = "DLL"
                OR WS-EXTENSION = "SYS"
                OR WS-EXTENSION = "OCX"

                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "GZIP"

            IF WS-EXTENSION = "GZ"
                OR WS-EXTENSION = "TGZ"

                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "7-ZIP"

            IF WS-EXTENSION = "7Z"
                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "WAV"

            IF WS-EXTENSION = "WAV"
                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN "TIFF"

            IF WS-EXTENSION = "TIF"
                OR WS-EXTENSION = "TIFF"

                MOVE "MATCH" TO WS-MATCH-STATUS
            ELSE
                MOVE "MISMATCH" TO WS-MATCH-STATUS
            END-IF

        WHEN OTHER
            MOVE "UNVERIFIED" TO WS-MATCH-STATUS

    END-EVALUATE

    *> DISPLAY FILE REPORT

    DISPLAY " "
    DISPLAY "================================"
    DISPLAY "          FILE ANALYSIS"
    DISPLAY "================================"

    DISPLAY "Filename: "
        FUNCTION TRIM(WS-FILENAME)

    DISPLAY "Extension: "
        FUNCTION TRIM(WS-EXTENSION)

    DISPLAY "Bytes examined: " WS-BYTES-READ

    DISPLAY " "
    DISPLAY "FILE IDENTIFICATION"
    DISPLAY "--------------------------------"

    DISPLAY "Detected format: "
        FUNCTION TRIM(WS-FORMAT)

    DISPLAY "Extension status: "
        FUNCTION TRIM(WS-MATCH-STATUS)

    *> MISMATCH WARNING

    IF WS-MATCH-STATUS = "MISMATCH"

        DISPLAY " "
        DISPLAY "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
        DISPLAY "WARNING: HEADER MISMATCH"
        DISPLAY "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"

        DISPLAY "File extension: "
            FUNCTION TRIM(WS-EXTENSION)

        DISPLAY "Actual signature: "
            FUNCTION TRIM(WS-FORMAT)

        DISPLAY "Investigate this file."

    END-IF

    *> DISPLAY MAGIC BYTES

    DISPLAY " "
    DISPLAY "MAGIC BYTES"
    DISPLAY "--------------------------------"

    PERFORM VARYING WS-INDEX FROM 1 BY 1
        UNTIL WS-INDEX > WS-BYTES-READ

        DISPLAY FUNCTION HEX-OF(
            WS-HEADER(WS-INDEX:1)
        ) WITH NO ADVANCING

        DISPLAY " " WITH NO ADVANCING

    END-PERFORM

    DISPLAY " "
    DISPLAY "--------------------------------"

    IF WS-FORMAT = "UNKNOWN"
        DISPLAY "No recognised signature found."
    ELSE
        DISPLAY "File signature recognised."
    END-IF

    *> RUN EXIF ANALYSIS AFTER FORMAT DETECTION

    PERFORM EXIF-ANALYSIS

    DISPLAY " "
    DISPLAY "Analysis Complete"

    STOP RUN.


*> =========================================
*> EXIF ANALYSIS
*> =========================================

EXIF-ANALYSIS.

    DISPLAY " "
    DISPLAY "================================"
    DISPLAY "         EXIF ANALYSIS"
    DISPLAY "================================"

    *> ONLY PROCESS SUPPORTED IMAGE FORMATS

    IF WS-FORMAT NOT = "JPEG"
        AND WS-FORMAT NOT = "TIFF"
        AND WS-FORMAT NOT = "PNG"

        DISPLAY "EXIF analysis skipped."
        DISPLAY "Unsupported image format."

        EXIT PARAGRAPH

    END-IF

    *> CREATE EXIFTOOL ARGUMENT FILE

    OPEN OUTPUT EXIF-ARGS

    IF WS-ARGS-STATUS NOT = "00"

        DISPLAY "Cannot create EXIF argument file."
        DISPLAY "File status: " WS-ARGS-STATUS

        EXIT PARAGRAPH

    END-IF

    MOVE "-a" TO EXIF-ARG-LINE
    WRITE EXIF-ARG-LINE

    MOVE "-G1" TO EXIF-ARG-LINE
    WRITE EXIF-ARG-LINE

    MOVE "-s" TO EXIF-ARG-LINE
    WRITE EXIF-ARG-LINE

    MOVE "-json" TO EXIF-ARG-LINE
    WRITE EXIF-ARG-LINE

    MOVE FUNCTION TRIM(WS-FILENAME)
        TO EXIF-ARG-LINE

    WRITE EXIF-ARG-LINE

    CLOSE EXIF-ARGS

    *> CLEAR OLD REPORT

    OPEN OUTPUT EXIF-REPORT

    IF WS-REPORT-STATUS NOT = "00"

        DISPLAY "Cannot create EXIF report."
        DISPLAY "File status: " WS-REPORT-STATUS

        EXIT PARAGRAPH

    END-IF

    CLOSE EXIF-REPORT

    *> EXECUTE EXIFTOOL

    DISPLAY " "
    DISPLAY "Extracting image metadata..."

    MOVE 0 TO WS-SYSTEM-STATUS

    CALL "SYSTEM" USING WS-SYSTEM-COMMAND
        RETURNING WS-SYSTEM-STATUS
    END-CALL

    IF WS-SYSTEM-STATUS NOT = 0

        DISPLAY "ExifTool execution failed."
        DISPLAY "System status: " WS-SYSTEM-STATUS
        DISPLAY "Check that ExifTool is installed and in PATH."

        EXIT PARAGRAPH

    END-IF

    *> READ EXIFTOOL JSON OUTPUT

    OPEN INPUT EXIF-REPORT

    IF WS-REPORT-STATUS NOT = "00"

        DISPLAY "Unable to open EXIF report."
        DISPLAY "File status: " WS-REPORT-STATUS

        EXIT PARAGRAPH

    END-IF

    MOVE "N" TO WS-EXIF-EOF

    DISPLAY " "
    DISPLAY "EXTRACTED METADATA"
    DISPLAY "--------------------------------"

    PERFORM UNTIL WS-EXIF-EOF = "Y"

        READ EXIF-REPORT

            AT END
                MOVE "Y" TO WS-EXIF-EOF

            NOT AT END
                DISPLAY FUNCTION TRIM(
                    EXIF-REPORT-LINE
                )

        END-READ

    END-PERFORM

    CLOSE EXIF-REPORT

    DISPLAY " "
    DISPLAY "EXIF analysis complete."

    EXIT PARAGRAPH.
