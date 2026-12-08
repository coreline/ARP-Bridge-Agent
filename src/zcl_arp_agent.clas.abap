CLASS zcl_arp_agent DEFINITION
  PUBLIC
  FINAL
  CREATE PUBLIC.

  PUBLIC SECTION.
    INTERFACES if_http_extension.

private section.

  constants GC_RELAY_HOST type STRING value 'arp.abap4.ru' ##NO_TEXT.
  class-data GV_STATEFUL type ABAP_BOOL value SPACE ##NO_TEXT.
ENDCLASS.



CLASS ZCL_ARP_AGENT IMPLEMENTATION.


* <SIGNATURE>---------------------------------------------------------------------------------------+
* | Instance Public Method ZCL_ARP_AGENT->IF_HTTP_EXTENSION~HANDLE_REQUEST
* +-------------------------------------------------------------------------------------------------+
* | [--->] SERVER                         TYPE REF TO IF_HTTP_SERVER
* +--------------------------------------------------------------------------------------</SIGNATURE>
  METHOD if_http_extension~handle_request.
    DATA: lv_action          TYPE string,
          lv_target_path     TYPE string,
          lv_target_uri      TYPE string,
          lo_adt_application TYPE REF TO if_adt_rest_rfc_application,
          lo_http_extension  TYPE REF TO if_http_extension,
          lv_json            TYPE string,
          lv_arp_id          TYPE string,
          lv_identity        TYPE string,
          lv_hash            TYPE string,
          lv_html            TYPE string,
          lv_status_code     TYPE i.

    CASE server->request->get_header_field( 'X-sap-adt-sessiontype' ).
      WHEN 'stateful'.
        gv_stateful = abap_true.
      WHEN 'stateless'.
        gv_stateful = abap_false.
    ENDCASE.

    lv_action = server->request->get_form_field( name = 'action' ).

    " ADT-Gateway: execute ADT resources through the ARP ICF service.
    " The browser agent sends the original ADT URI in this header so that
    " the request is dispatched here instead of to /sap/bc/adt.
    lv_target_path = server->request->get_header_field( name = 'X-ARP-Target-Path' ).

    server->response->set_header_field(
      name  = 'Cache-Control'
      value = 'no-store, no-cache, must-revalidate, max-age=0' ).

    server->response->set_header_field(
      name  = 'Pragma'
      value = 'no-cache' ).

    IF lv_target_path IS NOT INITIAL.
      SPLIT lv_target_path AT '?' INTO lv_target_uri DATA(lv_query_string).
      IF strlen( lv_target_uri ) < 11 OR
         lv_target_uri(11) <> '/sap/bc/adt' OR
         ( strlen( lv_target_uri ) > 11 AND lv_target_uri+11(1) <> '/' ) OR
         lv_target_uri CS '\\' OR
         lv_target_uri CS cl_abap_char_utilities=>cr_lf.
        server->response->set_status( code = 400 reason = 'Invalid ADT path' ).
        server->response->set_content_type( content_type = 'text/plain; charset=utf-8' ).
        server->response->set_cdata( data = 'Invalid ARP target path' ).
      ELSE.
        TRY.
            cl_adt_res_app_access=>get_application_resource(
              EXPORTING
                p_uri = lv_target_uri
              IMPORTING
                p_rfc_rest_appl = lo_adt_application ).

            IF lo_adt_application IS NOT BOUND.
              server->response->set_status( code = 404 reason = 'ADT resource not found' ).
            ELSE.
              lo_http_extension ?= lo_adt_application.

              "The ADT application expects its own URI as the request path.
              server->request->set_header_field(
                name = if_http_header_fields_sap=>path
                value = lv_target_uri ).
              server->request->set_header_field(
                name = if_http_header_fields_sap=>request_uri
                value = lv_target_path ).
              server->request->set_header_field(
                name = if_http_header_fields_sap=>script_name
                value = lo_adt_application->get_static_uri_path( ) ).

              lo_http_extension->handle_request( server ).

              " default HTTP handler is stateless
              IF gv_stateful = abap_true.
                server->set_session_stateful( stateful = if_http_server=>co_enabled ).
              ELSE.
                server->set_session_stateful( stateful = if_http_server=>co_disabled ).
              ENDIF.
            ENDIF.
          CATCH cx_root.
            server->response->set_status( code = 500 reason = 'ARP ADT dispatch failed' ).
            server->response->set_content_type( content_type = 'text/plain; charset=utf-8' ).
            server->response->set_cdata( data = 'Unable to dispatch ADT request through ARP service' ).
        ENDTRY.
      ENDIF.

      server->response->get_status( IMPORTING code = lv_status_code ).
      IF lv_status_code <> 200.
        server->response->set_header_field( name = 'Connection' value = 'close' ).
        server->response->set_header_field( name = 'sap-cache-control' value = '-u' ).
      ENDIF.
      RETURN.
    ENDIF.

    IF lv_action = 'health'.
      lv_json = '{"status":"ok","agent":"ARP"}'.
      server->response->set_status( code = 200 reason = 'OK' ).
      server->response->set_content_type( content_type = 'application/json; charset=utf-8' ).
      server->response->set_cdata( data = lv_json ).
    ELSE.
      lv_arp_id = server->request->get_form_field( name = 'arpId' ).

      IF lv_arp_id IS INITIAL.
        lv_identity = |{ sy-host }-{ sy-sysid }-{ sy-mandt }-{ sy-uname }|.
        TRY.
            CALL METHOD cl_abap_message_digest=>calculate_hash_for_char
              EXPORTING
                if_algorithm  = 'MD5'
                if_data       = lv_identity
              IMPORTING
                ef_hashstring = lv_hash.
          CATCH cx_abap_message_digest.
            server->response->set_status( code = 500 reason = 'ARP-ID generation failed' ).
            server->response->set_content_type( content_type = 'text/plain; charset=utf-8' ).
            server->response->set_cdata( data = 'Unable to calculate hash for ARP-ID' ).
        ENDTRY.
        IF lv_hash IS NOT INITIAL.
          lv_arp_id = lv_hash(32).
        ENDIF.
      ELSE.
        TRANSLATE lv_arp_id TO LOWER CASE.
        IF strlen( lv_arp_id ) <> 32 OR lv_arp_id CN '0123456789abcdef'.
          server->response->set_status( code = 400 reason = 'Invalid ARP-ID' ).
          server->response->set_content_type( content_type = 'text/plain; charset=utf-8' ).
          server->response->set_cdata( data = 'ARP-ID must contain exactly 32 hexadecimal characters' ).
        ENDIF.
      ENDIF.

      server->response->get_status( IMPORTING code = lv_status_code ).
      IF lv_status_code = 200 AND lv_arp_id IS NOT INITIAL.
        TRANSLATE lv_arp_id TO LOWER CASE.

        DATA(lv_endl) = cl_abap_char_utilities=>newline.

        lv_html = '<!doctype html>' && lv_endl
               && '<html lang="ru">' && lv_endl
               && '<head>' && lv_endl
               && '  <meta charset="utf-8">' && lv_endl
               && '  <meta name="viewport" content="width=device-width, initial-scale=1">' && lv_endl
               && '  <title>ARP Bridge Agent</title>' && lv_endl
               && '  <link rel="stylesheet" crossorigin="anonymous" href="https://' && gc_relay_host && '/arp-agent.css">' && lv_endl
               && '  <script>window.ARP_ID = "' && lv_arp_id && '";</script>' && lv_endl
               && '  <script defer crossorigin="anonymous" src="https://' && gc_relay_host && '/arp-agent.js"></script>' && lv_endl
               && '</head>' && lv_endl
               && '<body></body>' && lv_endl
               && '</html>' && lv_endl.

        server->response->set_status( code = 200 reason = 'OK' ).
        server->response->set_content_type( content_type = 'text/html; charset=utf-8' ).
        server->response->set_header_field( name = 'Cache-Control' value = 'no-store' ).
        server->response->set_cdata( data = lv_html ).
      ENDIF.
    ENDIF.

    server->response->get_status( IMPORTING code = lv_status_code ).
    IF lv_status_code <> 200.
      server->response->set_header_field( name = 'Connection' value = 'close' ).
      server->response->set_header_field( name = 'sap-cache-control' value = '-u' ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
